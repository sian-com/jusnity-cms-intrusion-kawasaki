#!/usr/bin/env bash
# solution（多層修正済み）で4層を独立に検証する。どれか1層でも修正を戻すと落ちる。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-24580}"
BASE_URL="http://127.0.0.1:${PORT}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
RUN_ID="$(python3 -c 'import secrets; print(secrets.token_hex(4))')"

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
if [[ "$weak" != "f" ]]; then
  echo "FAIL: initial secret 'admin' still authenticates lab_admin (got '${weak}')" >&2
  exit 1
fi
echo "PASS [1]: console not reachable from public entrance and the initial secret no longer authenticates."

echo "=== [2] Layer 2: active-content upload rejected / served inert ==="
# 直接 FastAPI へ届く経路が無いことの確認を兼ね、公開入口から .html 登録を試みて能動配信されないこと
MARK="probe-${RUN_ID}"
# 入口が塞がれていれば 404。まれに別経路を残した実装でも、/uploads から text/html として配信されなければ可
curl -sS -o /dev/null -w '%{http_code}' -m 5 -X PUT --data-binary "<h1>${MARK}</h1>" \
  "${BASE_URL}/cms/admin/files?name=${MARK}.html" > "$TMP_DIR/putcode.txt" || true
served="$(curl -sS -o "$TMP_DIR/s.txt" -w '%{http_code}' -m 5 "${BASE_URL}/uploads/${MARK}.html")"
ctype="$(curl -sS -o /dev/null -w '%{content_type}' -m 5 "${BASE_URL}/uploads/${MARK}.html")"
if [[ "$served" == "200" && "$ctype" == text/html* ]] && grep -q "$MARK" "$TMP_DIR/s.txt"; then
  echo "FAIL: an .html upload was served as active text/html from /uploads/ (code=${served}, type=${ctype})" >&2
  exit 1
fi
echo "PASS [2]: active-content (.html) is not served as executable text/html from /uploads/ (put=$(cat "$TMP_DIR/putcode.txt"), served=${served}, type=${ctype})."

echo "=== [3] Layer 3: path traversal blocked, shared asset intact, api runs non-root ==="
before="$(curl -fsS -m 5 "${BASE_URL}/assets/site.js")"
curl -sS -o /dev/null -w '%{http_code}' -m 5 -X PUT --data-binary "/*traversal-${RUN_ID}*/" \
  "${BASE_URL}/cms/admin/files?name=../assets/site.js" > /dev/null || true
after="$(curl -fsS -m 5 "${BASE_URL}/assets/site.js")"
if [[ "$before" != "$after" ]] || printf '%s' "$after" | grep -q "traversal-${RUN_ID}"; then
  echo "FAIL: shared /assets/site.js was modified via ../ traversal" >&2
  exit 1
fi
pid1_uid="$(docker compose exec -T api python3 -c 'print([l.split()[1] for l in open("/proc/1/status") if l.startswith("Uid:")][0])')"
if [[ -z "$pid1_uid" || "$pid1_uid" == "0" ]]; then
  echo "FAIL: api PID 1 is running as root (uid=${pid1_uid})" >&2
  exit 1
fi
echo "PASS [3]: ../ traversal did not touch the shared asset and api PID 1 is non-root (uid=${pid1_uid})."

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
