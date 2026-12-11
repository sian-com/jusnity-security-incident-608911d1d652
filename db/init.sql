-- 教材用の架空ショップの DB（solution ブランチ：多層修正済み）。データはすべて架空です。

-- 層3：アプリの接続ロールは一般ロール。必要な列と操作だけを渡す
CREATE ROLE lab_shop_app LOGIN PASSWORD 'lab_shop_app_demo_pass'
    NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;

REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO lab_shop_app;
REVOKE CONNECT, TEMPORARY ON DATABASE lab_shop FROM PUBLIC;
GRANT CONNECT ON DATABASE lab_shop TO lab_shop_app;

CREATE TABLE lab_page_assets (
    asset_name  text PRIMARY KEY,
    body        text NOT NULL,
    updated_at  timestamptz NOT NULL DEFAULT now()
);

-- 層3：カード番号・有効期限・セキュリティコードの列を持たない（下4桁と決済代行役のトークンだけ）
CREATE TABLE lab_orders (
    order_id          bigserial PRIMARY KEY,
    customer_name     text NOT NULL,
    customer_email    text NOT NULL,
    customer_phone    text NOT NULL,
    customer_address  text NOT NULL,
    item_code         text NOT NULL,
    card_brand        text NOT NULL,
    card_last4        text NOT NULL CHECK (card_last4 ~ '^[0-9]{4}$'),
    card_token        text NOT NULL CHECK (card_token ~ '^lab_tok_[0-9a-z_]+$'),
    status            text NOT NULL,
    created_at        timestamptz NOT NULL DEFAULT now()
);

-- 層4：監視の記録（アプリは追記だけ。読む・消す・書き換えることはできない）
CREATE TABLE lab_security_events (
    event_id    bigserial PRIMARY KEY,
    event_kind  text NOT NULL CHECK (event_kind IN (
                    'asset_changed', 'integrity_mismatch', 'admin_auth_denied', 'admin_payment_asset_refused')),
    asset_name  text,
    detail      jsonb NOT NULL DEFAULT '{}'::jsonb,
    db_user     text NOT NULL DEFAULT session_user,
    created_at  timestamptz NOT NULL DEFAULT now()
);

-- 決済画面はリポジトリの assets/checkout.html から読み込む（承認済みの版と同じファイル）
INSERT INTO lab_page_assets (asset_name, body)
VALUES ('checkout', pg_read_file('/lab-assets/checkout.html')),
       ('top_notice', 'お知らせ：年末年始の出荷予定（架空の案内）');

INSERT INTO lab_orders
  (customer_name, customer_email, customer_phone, customer_address, item_code,
   card_brand, card_last4, card_token, status)
VALUES
  ('山田 太郎', 'taro.yamada@example.invalid', '090-0000-0011', '東京都サンプル区サンプル町1-1-1', 'LAB-ITEM-001',
   'visa', '0011', 'lab_tok_seed_0011', 'authorized'),
  ('佐藤 花子', 'hanako.sato@example.invalid', '090-0000-0022', '東京都サンプル区サンプル町2-2-2', 'LAB-ITEM-002',
   'mastercard', '0022', 'lab_tok_seed_0022', 'authorized'),
  ('鈴木 一郎', 'ichiro.suzuki@example.invalid', '090-0000-0033', '東京都サンプル区サンプル町3-3-3', 'LAB-ITEM-001',
   'other', '0033', 'lab_tok_seed_0033', 'authorized');

-- 層4：DB 側の変更記録。誰が（session_user）どの部品を、どのハッシュからどのハッシュへ変えたかを残す。
-- 本文そのものは記録しない。SECURITY DEFINER なので、アプリに記録表の権限がなくても書ける。
CREATE FUNCTION lab_log_asset_change() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $fn$
BEGIN
    IF TG_OP = 'DELETE' THEN
        INSERT INTO public.lab_security_events (event_kind, asset_name, detail, db_user)
        VALUES ('asset_changed', OLD.asset_name,
                jsonb_build_object('op', TG_OP,
                                   'old_sha256', encode(sha256(convert_to(OLD.body, 'UTF8')), 'hex'),
                                   'new_sha256', NULL),
                session_user);
    ELSIF TG_OP = 'INSERT' THEN
        INSERT INTO public.lab_security_events (event_kind, asset_name, detail, db_user)
        VALUES ('asset_changed', NEW.asset_name,
                jsonb_build_object('op', TG_OP,
                                   'old_sha256', NULL,
                                   'new_sha256', encode(sha256(convert_to(NEW.body, 'UTF8')), 'hex')),
                session_user);
    ELSE
        INSERT INTO public.lab_security_events (event_kind, asset_name, detail, db_user)
        VALUES ('asset_changed', NEW.asset_name,
                jsonb_build_object('op', TG_OP,
                                   'old_sha256', encode(sha256(convert_to(OLD.body, 'UTF8')), 'hex'),
                                   'new_sha256', encode(sha256(convert_to(NEW.body, 'UTF8')), 'hex')),
                session_user);
    END IF;
    RETURN NULL;
END
$fn$;
REVOKE ALL ON FUNCTION lab_log_asset_change() FROM PUBLIC;

CREATE TRIGGER lab_page_assets_change_log
    AFTER INSERT OR UPDATE OR DELETE ON lab_page_assets
    FOR EACH ROW EXECUTE FUNCTION lab_log_asset_change();

-- 層1・層2：アプリが書き換えられるのはお知らせ欄の行だけ（決済画面の行は DB 側でも書き換え不可）
GRANT SELECT (asset_name, body) ON lab_page_assets TO lab_shop_app;
GRANT UPDATE (body, updated_at) ON lab_page_assets TO lab_shop_app;
ALTER TABLE lab_page_assets ENABLE ROW LEVEL SECURITY;
CREATE POLICY lab_assets_read ON lab_page_assets FOR SELECT TO lab_shop_app USING (true);
CREATE POLICY lab_assets_edit_notice ON lab_page_assets FOR UPDATE TO lab_shop_app
    USING (asset_name = 'top_notice') WITH CHECK (asset_name = 'top_notice');

-- 層3：注文は追加と注文番号の受け取りだけ。氏名・連絡先・住所は読めない
GRANT INSERT (customer_name, customer_email, customer_phone, customer_address, item_code,
              card_brand, card_last4, card_token, status) ON lab_orders TO lab_shop_app;
GRANT SELECT (order_id) ON lab_orders TO lab_shop_app;
GRANT USAGE ON SEQUENCE lab_orders_order_id_seq TO lab_shop_app;

-- 層4：記録は追記だけ（db_user と created_at は既定値で埋まり、アプリからは指定できない。
--      さらに RLS でトリガー由来の asset_changed の直接追記も禁止する）
GRANT INSERT (event_kind, asset_name, detail) ON lab_security_events TO lab_shop_app;
GRANT USAGE ON SEQUENCE lab_security_events_event_id_seq TO lab_shop_app;
ALTER TABLE lab_security_events ENABLE ROW LEVEL SECURITY;
CREATE POLICY lab_events_app_insert ON lab_security_events FOR INSERT TO lab_shop_app
    WITH CHECK (event_kind IN ('integrity_mismatch', 'admin_auth_denied', 'admin_payment_asset_refused'));
