-- 学習用の地域ポータル CMS（架空データのみ）
CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE ROLE portal_app LOGIN PASSWORD 'portal_app_demo_pass';

CREATE TABLE cms_users (
    user_id       SERIAL PRIMARY KEY,
    username      TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL DEFAULT 'editor',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 脆弱：導入時の初期パスワード（admin）のまま運用されている管理者アカウント
INSERT INTO cms_users (username, password_hash, role)
VALUES ('lab_admin', crypt('admin', gen_salt('bf', 8)), 'admin');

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

-- 脆弱：とうに終わった年度の申込者情報が、使い道のないまま消されずに残っている
INSERT INTO event_applicants (event_id, full_name, email, phone, applied_at) VALUES
((SELECT event_id FROM portal_events WHERE event_code = 'EV-2016'), '山田 太郎', 'taro.yamada.2016@example.invalid', '090-0000-0011', TIMESTAMPTZ '2016-11-01 10:00:00+09'),
((SELECT event_id FROM portal_events WHERE event_code = 'EV-2016'), '佐藤 花子', 'hanako.sato.2016@example.invalid', '090-0000-0012', TIMESTAMPTZ '2016-11-02 10:00:00+09'),
((SELECT event_id FROM portal_events WHERE event_code = 'EV-2019'), '鈴木 一郎', 'ichiro.suzuki.2019@example.invalid', '090-0000-0013', TIMESTAMPTZ '2019-11-05 10:00:00+09'),
((SELECT event_id FROM portal_events WHERE event_code = 'EV-2019'), '伊藤 美咲', 'misaki.ito.2019@example.invalid', '090-0000-0014', TIMESTAMPTZ '2019-11-06 10:00:00+09'),
((SELECT event_id FROM portal_events WHERE event_code = 'EV-2023'), '渡辺 健太', 'kenta.watanabe.2023@example.invalid', '090-0000-0015', TIMESTAMPTZ '2023-11-10 10:00:00+09'),
((SELECT event_id FROM portal_events WHERE event_code = 'EV-2023'), '中村 彩', 'aya.nakamura.2023@example.invalid', '090-0000-0016', TIMESTAMPTZ '2023-11-11 10:00:00+09'),
((SELECT event_id FROM portal_events WHERE event_code = 'EV-2026'), '高橋 翔', 'sho.takahashi.2026@example.invalid', '090-0000-0021', TIMESTAMPTZ '2026-11-20 10:00:00+09'),
((SELECT event_id FROM portal_events WHERE event_code = 'EV-2026'), '小林 結衣', 'yui.kobayashi.2026@example.invalid', '090-0000-0022', TIMESTAMPTZ '2026-11-21 10:00:00+09');

GRANT USAGE ON SCHEMA public TO portal_app;
GRANT SELECT ON cms_users, cms_articles, portal_events TO portal_app;
GRANT SELECT, INSERT, DELETE ON event_applicants TO portal_app;
GRANT USAGE, SELECT ON SEQUENCE event_applicants_applicant_id_seq TO portal_app;
