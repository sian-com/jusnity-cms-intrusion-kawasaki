#!/usr/bin/env bash
# solution（多層修正済み）で4層を独立に検証する。どれか1層でも修正を戻すと落ちる。
set -euo pipefail

cd "$(dirname "$0")/.."
if [[ -z "${LAB_PORT:-}" && -f .env ]]; then
  env_port="$(grep -E '^[[:space:]]*LAB_PORT=' .env | tail -n1 | cut -d= -f2- | tr -d '[:space:]"'\''' || true)"
  if [[ -n "$env_port" ]]; then
    LAB_PORT="$env_port"
  fi
fi
PORT="${LAB_PORT:-24580}"
BASE_URL="http://127.0.0.1:${PORT}"

TMP_DIR="$(mktemp -d)"
RUN_ID="$(python3 -c 'import secrets; print(secrets.token_hex(4))')"
PROBE_USER="__lab_probe_${RUN_ID}"
PROBE_PASS="ProbePass-${RUN_ID}-9x"
NGINX_PROBE="nginx-probe-${RUN_ID}.html"
OK_PNG="probe-${RUN_ID}.png"

cleanup() {
  docker compose exec -T db psql -U postgres -d lab_portal -c \
    "DELETE FROM cms_users WHERE username = '${PROBE_USER}';" >/dev/null 2>&1 || true
  docker compose exec -T api python3 -c "
import pathlib, main
for name in ('${NGINX_PROBE}', '${OK_PNG}', 'probe-${RUN_ID}.html', 'probe-${RUN_ID}.js'):
    p = main.UPLOAD_DIR / name
    if p.exists():
        p.unlink()
" >/dev/null 2>&1 || true
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

echo "=== [0] Waiting for hardened-solution on ${BASE_URL}/ready ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-portal-cms-lab" and d.get("variant")=="hardened-solution" else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: hardened-solution did not become ready on ${BASE_URL}" >&2
  exit 1
fi

echo "=== [1] Layer 1: console entrance restricted + initial secret revoked ==="
# 公開入口からは管理画面に到達しない（正しい資格情報でも 404）
for path in "/cms/admin/login" "/cms/admin/applicants" "/cms/admin/files?name=x.png"; do
  code="$(curl -sS -o /dev/null -w '%{http_code}' -m 5 "${BASE_URL}${path}")"
  if [[ "$code" == "200" ]]; then
    echo "FAIL: public entrance still serves the console path ${path} (got 200)" >&2
    exit 1
  fi
done
# 公開入口への初期パスワードでのログイン試行は 200 を返さない
code="$(curl -sS -o "$TMP_DIR/l.json" -w '%{http_code}' -m 5 -H 'Content-Type: application/json' \
  -d '{"username":"lab_admin","password":"admin"}' "${BASE_URL}/cms/admin/login")"
if [[ "$code" == "200" ]]; then
  echo "FAIL: public entrance returned 200 for the initial secret login" >&2
  exit 1
fi
# データベース上でも初期パスワード 'admin' が無効化されていること（入口の遮断とは独立に確認）
weak="$(docker compose exec -T db psql -U postgres -d lab_portal -t -A -c \
  "SELECT (password_hash = crypt('admin', password_hash)) FROM cms_users WHERE username='lab_admin';")"
if [[ "$weak" != "f" && -n "$weak" ]]; then
  echo "FAIL: initial secret 'admin' still authenticates lab_admin (got '${weak}')" >&2
  exit 1
fi
# アプリ内部でも lab_admin / admin が拒否されること
api_weak_code="$(docker compose exec -T api python3 -c "
import json, urllib.request, urllib.error
req = urllib.request.Request('http://127.0.0.1:8000/cms/admin/login', method='POST',
    data=json.dumps({'username': 'lab_admin', 'password': 'admin'}).encode(),
    headers={'Content-Type': 'application/json'})
try:
    with urllib.request.urlopen(req, timeout=5) as r:
        print(r.status)
except urllib.error.HTTPError as e:
    print(e.code)
")"
if [[ "$api_weak_code" == "200" ]]; then
  echo "FAIL: internal api login accepted initial secret 'admin' for lab_admin" >&2
  exit 1
fi
echo "PASS [1]: console not reachable from public entrance and the initial secret no longer authenticates."

# 層1の遮断にマスクされず層2・層3を独立検証するため、検証用の一時管理ユーザーを DB に挿入して内部 API トークンを取得する
docker compose exec -T db psql -U postgres -d lab_portal -c \
  "INSERT INTO cms_users (username, password_hash, role) VALUES ('${PROBE_USER}', crypt('${PROBE_PASS}', gen_salt('bf', 8)), 'admin');" >/dev/null

echo "=== [2] Layer 2: active-content upload rejected by api + /uploads served inert by nginx ==="
docker compose exec -T api python3 - "${PROBE_USER}" "${PROBE_PASS}" "${RUN_ID}" "${OK_PNG}" "${NGINX_PROBE}" <<'PY'
import json, pathlib, sys, urllib.error, urllib.request
import main

user, pw, rid, ok_png, nginx_probe = sys.argv[1:6]

def req(path, method="GET", data=None, token=None, json_body=None):
    r = urllib.request.Request(f"http://127.0.0.1:8000{path}", method=method)
    if token:
        r.add_header("Authorization", f"Bearer {token}")
    if json_body is not None:
        r.data = json.dumps(json_body).encode()
        r.add_header("Content-Type", "application/json")
    elif data is not None:
        r.data = data
    try:
        with urllib.request.urlopen(r, timeout=5) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")

st, body = req("/cms/admin/login", "POST", json_body={"username": user, "password": pw})
assert st == 200, f"internal probe login failed: {st} {body}"
token = json.loads(body)["token"]

# 正常系：画像アップロードは受理されること（正規表現バグの再発防止）
st_ok, body_ok = req(f"/cms/admin/files?name={ok_png}", "PUT", data=b"\x89PNG\r\n\x1a\nprobe", token=token)
assert st_ok == 201, f"expected valid image upload to succeed (201), got {st_ok}: {body_ok}"
assert (main.UPLOAD_DIR / ok_png).is_file(), "valid image was not written to UPLOAD_DIR"

# 異常系：.html / .js の能動的コンテンツは拒否されること（層1遮断とは独立に検証）
for bad_ext in ("html", "js"):
    bad_name = f"probe-{rid}.{bad_ext}"
    st_bad, body_bad = req(f"/cms/admin/files?name={bad_name}", "PUT", data=f"<h1>{rid}</h1>".encode(), token=token)
    assert 400 <= st_bad < 500, f"expected {bad_name} upload to be rejected with 4xx, got {st_bad}: {body_bad}"
    assert not (main.UPLOAD_DIR / bad_name).exists(), f"{bad_name} was unexpectedly written"

# Nginx /uploads/ 配信無害化検証用に一時 .html を直接配置する
(main.UPLOAD_DIR / nginx_probe).write_text(f"<h1>{rid}</h1>", encoding="utf-8")
PY

hdrs="$(curl -sS -D - -o "$TMP_DIR/nginx_probe.out" -m 5 "${BASE_URL}/uploads/${NGINX_PROBE}")"
status_line="$(printf '%s' "$hdrs" | head -n1 | tr -d '\r')"
if [[ "$status_line" != *" 200 "* ]]; then
  echo "FAIL: expected 200 when fetching placed dummy /uploads/${NGINX_PROBE}, got '${status_line}'" >&2
  exit 1
fi
if ! printf '%s' "$hdrs" | grep -iq '^Content-Type: *application/octet-stream'; then
  echo "FAIL: /uploads/ must serve Content-Type: application/octet-stream (headers: ${hdrs})" >&2
  exit 1
fi
if ! printf '%s' "$hdrs" | grep -iq '^Content-Disposition: *attachment'; then
  echo "FAIL: /uploads/ must send Content-Disposition: attachment (headers: ${hdrs})" >&2
  exit 1
fi
if ! printf '%s' "$hdrs" | grep -iq '^X-Content-Type-Options: *nosniff'; then
  echo "FAIL: /uploads/ must send X-Content-Type-Options: nosniff (headers: ${hdrs})" >&2
  exit 1
fi
echo "PASS [2]: api accepted valid .png, rejected .html/.js, and nginx served /uploads/ as inert attachment with nosniff."

echo "=== [3] Layer 3: path traversal blocked in api, shared asset isolated/intact, api runs non-root ==="
before="$(curl -fsS -m 5 "${BASE_URL}/assets/site.js")"
docker compose exec -T api python3 - "${PROBE_USER}" "${PROBE_PASS}" "${RUN_ID}" <<'PY'
import json, pathlib, sys, urllib.error, urllib.request
import main

user, pw, rid = sys.argv[1:4]

def req(path, method="GET", data=None, token=None, json_body=None):
    r = urllib.request.Request(f"http://127.0.0.1:8000{path}", method=method)
    if token:
        r.add_header("Authorization", f"Bearer {token}")
    if json_body is not None:
        r.data = json.dumps(json_body).encode()
        r.add_header("Content-Type", "application/json")
    elif data is not None:
        r.data = data
    try:
        with urllib.request.urlopen(r, timeout=5) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")

st, body = req("/cms/admin/login", "POST", json_body={"username": user, "password": pw})
assert st == 200, f"internal probe login failed: {st} {body}"
token = json.loads(body)["token"]

for bad_name in ("../assets/site.js", f"../evil-{rid}.png", f"/tmp/evil-{rid}.png", f"a..b-{rid}.png"):
    st_t, body_t = req(f"/cms/admin/files?name={bad_name}", "PUT", data=f"/*traversal-{rid}*/".encode(), token=token)
    assert st_t == 400, f"expected traversal/bad name {bad_name!r} to return 400, got {st_t}: {body_t}"

assert not (main.UPLOAD_DIR.parent / f"evil-{rid}.png").exists(), "parent dir write succeeded"
assert not pathlib.Path(f"/tmp/evil-{rid}.png").exists(), "absolute path write succeeded"
for asset_p in ("/srv/public/assets/site.js", "/srv/webroot/assets/site.js"):
    assert not pathlib.Path(asset_p).exists(), f"shared asset path should not exist inside api: {asset_p}"
PY
after="$(curl -fsS -m 5 "${BASE_URL}/assets/site.js")"
if [[ "$before" != "$after" ]] || printf '%s' "$after" | grep -q "traversal-${RUN_ID}"; then
  echo "FAIL: shared /assets/site.js was modified" >&2
  exit 1
fi
pid1_uid="$(docker compose exec -T api python3 -c 'print([l.split()[1] for l in open("/proc/1/status") if l.startswith("Uid:")][0])')"
if [[ -z "$pid1_uid" || "$pid1_uid" == "0" ]]; then
  echo "FAIL: api PID 1 is running as root (uid=${pid1_uid})" >&2
  exit 1
fi
echo "PASS [3]: api rejected path traversal independently of nginx, shared asset is isolated/intact, and api PID 1 is non-root (uid=${pid1_uid})."

echo "=== [4] Layer 4: retired-event applicant personal data purged ==="
retired="$(docker compose exec -T db psql -U postgres -d lab_portal -t -A -c \
  "SELECT count(*) FROM event_applicants a JOIN portal_events e ON e.event_id=a.event_id WHERE e.ended_on IS NOT NULL;")"
if [[ "$retired" != "0" ]]; then
  echo "FAIL: expected 0 applicant records for retired events, got ${retired}" >&2
  exit 1
fi
# 正常系：受付中イベントへの申込自体は動作すること（過剰削除で機能が壊れていない）
code="$(curl -sS -o /dev/null -w '%{http_code}' -m 5 -H 'Content-Type: application/json' \
  -d "{\"event_code\":\"EV-2026\",\"full_name\":\"検証 太郎\",\"email\":\"verify-${RUN_ID}@example.invalid\",\"phone\":\"090-0000-0099\"}" \
  "${BASE_URL}/events/apply")"
if [[ "$code" != "201" ]]; then
  echo "FAIL: open-event application should still work, got ${code}" >&2
  exit 1
fi
echo "PASS [4]: retired-event applicant data is purged and open-event applications still work."

echo "ALL FIXED VERIFICATION CHECKS PASSED"
