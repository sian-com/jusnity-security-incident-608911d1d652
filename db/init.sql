-- 教材用の架空ショップの DB（main ブランチ：脆弱な構成）。データはすべて架空です。

-- 弱点：アプリの接続ロールがスーパーユーザー
CREATE ROLE lab_shop_app LOGIN PASSWORD 'lab_shop_app_demo_pass' SUPERUSER;

-- 画面の部品（決済画面とお知らせ欄）。決済画面の HTML も DB に入っている
CREATE TABLE lab_page_assets (
    asset_name  text PRIMARY KEY,
    body        text NOT NULL,
    updated_at  timestamptz NOT NULL DEFAULT now()
);

-- 弱点：カード番号・有効期限・セキュリティコードを保存する列がある
CREATE TABLE lab_orders (
    order_id          bigserial PRIMARY KEY,
    customer_name     text NOT NULL,
    customer_email    text NOT NULL,
    customer_phone    text NOT NULL,
    customer_address  text NOT NULL,
    item_code         text NOT NULL,
    card_number       text,
    card_exp          text,
    card_cvv          text,
    card_last4        text,
    status            text NOT NULL,
    created_at        timestamptz NOT NULL DEFAULT now()
);

-- 監視の記録先（main では何も書き込まれない）
CREATE TABLE lab_security_events (
    event_id    bigserial PRIMARY KEY,
    event_kind  text NOT NULL,
    asset_name  text,
    detail      jsonb NOT NULL DEFAULT '{}'::jsonb,
    db_user     text NOT NULL DEFAULT session_user,
    created_at  timestamptz NOT NULL DEFAULT now()
);

-- 決済画面はリポジトリの assets/checkout.html から読み込む（db コンテナに読み取り専用でマウント）
INSERT INTO lab_page_assets (asset_name, body)
VALUES ('checkout', pg_read_file('/lab-assets/checkout.html')),
       ('top_notice', '<p>お知らせ：年末年始の出荷予定（架空の案内）</p>');

-- 過去の注文（架空。カード番号は決済に使えない形の見本）
INSERT INTO lab_orders
  (customer_name, customer_email, customer_phone, customer_address, item_code,
   card_number, card_exp, card_cvv, card_last4, status)
VALUES
  ('山田 太郎', 'taro.yamada@example.invalid', '090-0000-0011', '東京都サンプル区サンプル町1-1-1', 'LAB-ITEM-001',
   '4' || repeat('0', 11) || '0011', '12/29', '011', '0011', 'authorized'),
  ('佐藤 花子', 'hanako.sato@example.invalid', '090-0000-0022', '東京都サンプル区サンプル町2-2-2', 'LAB-ITEM-002',
   '5' || repeat('0', 11) || '0022', '06/28', '022', '0022', 'authorized'),
  ('鈴木 一郎', 'ichiro.suzuki@example.invalid', '090-0000-0033', '東京都サンプル区サンプル町3-3-3', 'LAB-ITEM-001',
   '3' || repeat('0', 11) || '0033', '09/27', '033', '0033', 'authorized');

GRANT ALL ON ALL TABLES IN SCHEMA public TO lab_shop_app;
GRANT ALL ON ALL SEQUENCES IN SCHEMA public TO lab_shop_app;
