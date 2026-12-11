-- 学習用の地域ポータル CMS（多層修正済み・架空データのみ）
CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE ROLE portal_app LOGIN PASSWORD 'portal_app_demo_pass';

CREATE TABLE cms_users (
    user_id       SERIAL PRIMARY KEY,
    username      TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL DEFAULT 'editor',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 層1対策：初期パスワードを無効化し、強いデモ用資格情報に置き換える（'admin' ではログインできない）
INSERT INTO cms_users (username, password_hash, role)
VALUES ('lab_admin', crypt('Str0ng-Demo-Console-Pass_7f3a', gen_salt('bf', 8)), 'admin');

CREATE TABLE cms_articles (
    article_id SERIAL PRIMARY KEY,
    slug       TEXT NOT NULL UNIQUE,
    title      TEXT NOT NULL,
    body       TEXT NOT NULL,
    published  BOOLEAN NOT NULL DEFAULT TRUE
);

INSERT INTO cms_articles (slug, title, body) VALUES
('spot-riverside', 'サンプル川沿いの撮影スポット案内', '東京都サンプル区の川沿いで撮影できる場所と申請の流れを紹介します。'),
('spot-old-street', 'サンプル旧街道の撮影ガイド', '旧街道の撮影には事前の届け出が必要です（架空の案内です）。'),
('festival-2026', 'デモ映像祭2026 参加者募集', 'デモ映像祭2026の観覧申込を受け付けています（架空のイベントです）。');

CREATE TABLE portal_events (
    event_id   SERIAL PRIMARY KEY,
    event_code TEXT NOT NULL UNIQUE,
    title      TEXT NOT NULL,
    ended_on   DATE            -- NULL は受付中
);

INSERT INTO portal_events (event_code, title, ended_on) VALUES
('EV-2016', 'デモ映像祭2016', DATE '2016-12-10'),
('EV-2019', 'デモ映像祭2019', DATE '2019-12-07'),
('EV-2023', 'デモ映像祭2023', DATE '2023-12-02'),
('EV-2026', 'デモ映像祭2026', NULL);

CREATE TABLE event_applicants (
    applicant_id SERIAL PRIMARY KEY,
    event_id     INTEGER NOT NULL REFERENCES portal_events(event_id),
    full_name    TEXT NOT NULL,
    email        TEXT NOT NULL,
    phone        TEXT,
    applied_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 層4対策：終了した年度（EV-2016/2019/2023）の申込者情報は保持せず、受付中のイベントのみ残す
INSERT INTO event_applicants (event_id, full_name, email, phone, applied_at) VALUES
((SELECT event_id FROM portal_events WHERE event_code = 'EV-2026'), '高橋 翔', 'sho.takahashi.2026@example.invalid', '090-0000-0021', TIMESTAMPTZ '2026-11-20 10:00:00+09'),
((SELECT event_id FROM portal_events WHERE event_code = 'EV-2026'), '小林 結衣', 'yui.kobayashi.2026@example.invalid', '090-0000-0022', TIMESTAMPTZ '2026-11-21 10:00:00+09');

GRANT USAGE ON SCHEMA public TO portal_app;
GRANT SELECT ON cms_users, cms_articles, portal_events TO portal_app;
GRANT SELECT, INSERT, DELETE ON event_applicants TO portal_app;
GRANT USAGE, SELECT ON SEQUENCE event_applicants_applicant_id_seq TO portal_app;
