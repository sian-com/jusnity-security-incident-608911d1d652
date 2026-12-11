"""教材用の小さな通販サイト（main ブランチ：脆弱な構成）。

- 実在のサービスを写したものではありません。データはすべて架空です。
- 意図的に次の弱点を残しています。
  1. 画面の部品を書き換える保守用 API（/admin/api/assets/...）に認証がなく、
     公開の入口（gateway）からそのまま届く。
  2. 決済画面（checkout）は DB に入った HTML をそのまま返す。誰かに書き換えられても
     気付かずに配り続ける（承認済みの版との照合も、ブラウザ側の送信先の制限もない）。
  3. 注文の受付で、カード番号・有効期限・セキュリティコードを含む入力をすべて DB に保存する。
     アプリの DB ロールはスーパーユーザー。
  4. 決済画面が書き換えられても、どこにも記録が残らない。
"""

import json
import os
import urllib.parse

import psycopg
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse

SERVICE_ID = "jusnity-shop-checkout-lab"
VARIANT = "vulnerable-main"
DATABASE_URL = os.environ["DATABASE_URL"]
MAX_BODY = 64 * 1024

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

TOP_PAGE = """<!doctype html>
<html lang="ja">
<head><meta charset="utf-8"><title>教材用の架空ショップ</title></head>
<body>
<main>
<h1>教材用の架空ショップ</h1>
<section id="lab-notice">__NOTICE__</section>
<p><a href="/checkout">ご注文手続きへ</a></p>
</main>
</body>
</html>
"""


def db():
    return psycopg.connect(DATABASE_URL, autocommit=True)


def get_asset(conn, name: str):
    row = conn.execute(
        "SELECT body FROM lab_page_assets WHERE asset_name = %s", (name,)
    ).fetchone()
    return row[0] if row else None


async def read_payload(request: Request):
    raw = await request.body()
    if len(raw) > MAX_BODY:
        return None
    ctype = request.headers.get("content-type", "").split(";")[0].strip().lower()
    if ctype == "application/json":
        try:
            data = json.loads(raw or b"{}")
        except ValueError:
            return None
        return data if isinstance(data, dict) else None
    if ctype == "application/x-www-form-urlencoded":
        parsed = urllib.parse.parse_qs(raw.decode("utf-8", "replace"), keep_blank_values=True)
        return {k: v[0] for k, v in parsed.items()}
    return None


@app.get("/ready")
def ready():
    with db() as conn:
        n = conn.execute("SELECT count(asset_name) FROM lab_page_assets").fetchone()[0]
    return {"service": SERVICE_ID, "variant": VARIANT, "assets_seeded": n}


@app.get("/", response_class=HTMLResponse)
def top_page():
    with db() as conn:
        notice = get_asset(conn, "top_notice") or ""
    # 弱点：お知らせ欄の HTML をそのまま差し込む
    return HTMLResponse(TOP_PAGE.replace("__NOTICE__", notice))


@app.get("/checkout", response_class=HTMLResponse)
def checkout_page():
    with db() as conn:
        body = get_asset(conn, "checkout")
    if body is None:
        return HTMLResponse("<p>not found</p>", status_code=404)
    # 弱点：DB の中身を照合せずにそのまま配る（改ざんされても気付かない）
    return HTMLResponse(body)


REQUIRED_ORDER_FIELDS = (
    "customer_name", "customer_email", "customer_phone", "customer_address",
    "card_number", "card_exp", "card_cvv", "item_code",
)


@app.post("/api/checkout")
async def api_checkout(request: Request):
    data = await read_payload(request)
    if data is None:
        return JSONResponse({"error": "invalid_input"}, status_code=422)
    values = {k: str(data.get(k, "")).strip() for k in REQUIRED_ORDER_FIELDS}
    if any(not v for v in values.values()):
        return JSONResponse({"error": "invalid_input"}, status_code=422)
    card_digits = "".join(ch for ch in values["card_number"] if ch.isdigit())
    with db() as conn:
        # 弱点：カード番号・有効期限・セキュリティコードまで、そのまま保存する
        order_id = conn.execute(
            """
            INSERT INTO lab_orders
              (customer_name, customer_email, customer_phone, customer_address, item_code,
               card_number, card_exp, card_cvv, card_last4, status)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, 'authorized')
            RETURNING order_id
            """,
            (
                values["customer_name"], values["customer_email"], values["customer_phone"],
                values["customer_address"], values["item_code"],
                card_digits, values["card_exp"], values["card_cvv"], card_digits[-4:],
            ),
        ).fetchone()[0]
    return {"order_id": order_id, "status": "authorized", "card_last4": card_digits[-4:]}


@app.post("/admin/api/assets/{asset_name}")
async def admin_update_asset(asset_name: str, request: Request):
    # 弱点：保守用の書き換え API に認証がない。公開の入口からも届く
    data = await read_payload(request)
    if data is None or not isinstance(data.get("body"), str):
        return JSONResponse({"error": "invalid_input"}, status_code=422)
    with db() as conn:
        cur = conn.execute(
            "UPDATE lab_page_assets SET body = %s, updated_at = now() WHERE asset_name = %s",
            (data["body"], asset_name),
        )
        if cur.rowcount == 0:
            return JSONResponse({"error": "not_found"}, status_code=404)
    # 弱点：誰がいつ何を書き換えたかを記録しない
    return {"updated": asset_name}
