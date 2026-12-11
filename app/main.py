"""教材用の小さな通販サイト（solution ブランチ：多層修正済み）。

- 実在のサービスを写したものではありません。データはすべて架空です。
- 層1（侵入口）  ：保守用 API は X-Lab-Admin-Token が一致したときだけ受け付ける（gateway でも公開側から遮断）。
                   決済画面は保守用 API では書き換えられない（リリースで差し替える）。
- 層2（改ざん）  ：決済画面は、読み取り専用でマウントした承認済みの版と SHA-256 で照合し、
                   一致しなければ配らない（503）。CSP で送信先・読み込み先を自サイトに限る。
- 層3（保存）    ：カード番号とセキュリティコードは保存しない（下4桁と決済代行役のトークンだけ）。
                   DB ロールは最小権限（db/init.sql）。
- 層4（監視）    ：照合の不一致・保守用 API の認証失敗・決済画面の書き換え拒否を lab_security_events に追記する。
                   DB 側でも決済画面の行の変更をトリガーで記録する（db/init.sql）。
"""

import hashlib
import hmac
import html
import json
import os
import re
import secrets
import urllib.parse
from pathlib import Path

import psycopg
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from psycopg.types.json import Jsonb

SERVICE_ID = "jusnity-shop-checkout-lab"
VARIANT = "hardened-solution"
DATABASE_URL = os.environ["DATABASE_URL"]
MAX_BODY = 64 * 1024

# 層1：トークンは起動時にハッシュにしてから持つ。短すぎる・未設定なら保守用 API を閉じる（fail closed）
_raw_admin_token = os.environ.get("LAB_ADMIN_TOKEN", "")
ADMIN_TOKEN_DIGEST = (
    hashlib.sha256(_raw_admin_token.encode("utf-8")).digest() if len(_raw_admin_token) >= 16 else None
)
del _raw_admin_token
ADMIN_EDITABLE_ASSETS = {"top_notice"}

# 層2：決済画面の承認済みの版（コンテナへ読み取り専用でマウント）
APPROVED_PAYMENT_ASSETS = {"checkout": Path("/app/approved/checkout.html")}

CSP = (
    "default-src 'self'; script-src 'self'; connect-src 'self'; img-src 'self'; style-src 'self'; "
    "form-action 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'"
)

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

UNAVAILABLE_PAGE = """<!doctype html>
<html lang="ja"><head><meta charset="utf-8"><title>一時停止中</title></head>
<body><p>決済画面を一時停止しています。しばらくしてからお試しください。</p></body></html>
"""


def db():
    return psycopg.connect(DATABASE_URL, autocommit=True)


def html_response(body: str, status_code: int = 200) -> HTMLResponse:
    resp = HTMLResponse(body, status_code=status_code)
    resp.headers["Content-Security-Policy"] = CSP
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Cache-Control"] = "no-store"
    return resp


def record_event(conn, kind: str, asset_name, detail: dict) -> None:
    # 層4：カード情報・トークン・本文は入れない（種別・対象・ハッシュ・状態だけ）
    conn.execute(
        "INSERT INTO lab_security_events (event_kind, asset_name, detail) VALUES (%s, %s, %s)",
        (kind, asset_name, Jsonb(detail)),
    )


def get_asset(conn, name: str):
    row = conn.execute(
        "SELECT body FROM lab_page_assets WHERE asset_name = %s", (name,)
    ).fetchone()
    return row[0] if row else None


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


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
    # お知らせ欄は文字として表示する（HTML として解釈させない）
    return html_response(TOP_PAGE.replace("__NOTICE__", "<p>" + html.escape(notice) + "</p>"))


@app.get("/checkout", response_class=HTMLResponse)
def checkout_page():
    approved_path = APPROVED_PAYMENT_ASSETS["checkout"]
    try:
        approved_digest = hashlib.sha256(approved_path.read_bytes()).hexdigest()
    except OSError:
        approved_digest = None
    with db() as conn:
        body = get_asset(conn, "checkout")
        actual_digest = sha256_text(body) if body is not None else None
        if approved_digest is None or actual_digest != approved_digest:
            # 層2：承認済みの版と違えば配らない。層4：不一致を記録する
            record_event(conn, "integrity_mismatch", "checkout", {
                "expected_sha256": approved_digest,
                "actual_sha256": actual_digest,
                "action": "served_503",
            })
            return html_response(UNAVAILABLE_PAGE, status_code=503)
    return html_response(body)


REQUIRED_ORDER_FIELDS = (
    "customer_name", "customer_email", "customer_phone", "customer_address",
    "card_number", "card_exp", "card_cvv", "item_code",
)
EXP_RE = re.compile(r"^(0[1-9]|1[0-2])/([0-9]{2})$")
CVV_RE = re.compile(r"^[0-9]{3,4}$")
ITEM_RE = re.compile(r"^LAB-ITEM-[0-9]{3}$")


def luhn_ok(digits: str) -> bool:
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def card_brand(digits: str) -> str:
    if digits.startswith("4"):
        return "visa"
    if digits[:2] in {"51", "52", "53", "54", "55"}:
        return "mastercard"
    if digits[:2] in {"34", "37"}:
        return "amex"
    if digits[:2] == "35":
        return "jcb"
    return "other"


def lab_psp_tokenize(digits: str, exp: str, cvv: str) -> str:
    """決済代行会社の役（教材用の置き換え）。カード情報を受け取り、参照用のトークンだけを返す。

    実運用では、カード番号を自社サーバーに通さない決済方式（決済代行会社の画面や
    トークン化）を使う。ここでは受け取った値を保存せずに捨てる動きだけを示す。
    """
    del digits, exp, cvv
    return "lab_tok_" + secrets.token_hex(12)


@app.post("/api/checkout")
async def api_checkout(request: Request):
    data = await read_payload(request)
    if data is None:
        return JSONResponse({"error": "invalid_input"}, status_code=422)
    if not all(isinstance(data.get(k), str) for k in REQUIRED_ORDER_FIELDS):
        return JSONResponse({"error": "invalid_input"}, status_code=422)
    values = {k: data[k].strip() for k in REQUIRED_ORDER_FIELDS}
    if any(not v for v in values.values()) or any(len(v) > 200 for v in values.values()):
        return JSONResponse({"error": "invalid_input"}, status_code=422)
    digits = re.sub(r"[ -]", "", values["card_number"])
    if not luhn_ok(digits) or not EXP_RE.match(values["card_exp"]) or not CVV_RE.match(values["card_cvv"]):
        return JSONResponse({"error": "invalid_input"}, status_code=422)
    if not ITEM_RE.match(values["item_code"]):
        return JSONResponse({"error": "invalid_input"}, status_code=422)
    token = lab_psp_tokenize(digits, values["card_exp"], values["card_cvv"])
    last4 = digits[-4:]
    brand = card_brand(digits)
    with db() as conn:
        # 層3：カード番号・有効期限・セキュリティコードは保存しない
        order_id = conn.execute(
            """
            INSERT INTO lab_orders
              (customer_name, customer_email, customer_phone, customer_address, item_code,
               card_brand, card_last4, card_token, status)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, 'authorized')
            RETURNING order_id
            """,
            (
                values["customer_name"], values["customer_email"], values["customer_phone"],
                values["customer_address"], values["item_code"], brand, last4, token,
            ),
        ).fetchone()[0]
    return {"order_id": order_id, "status": "authorized", "card_last4": last4}


def admin_token_ok(request: Request) -> bool:
    if ADMIN_TOKEN_DIGEST is None:
        return False
    provided = request.headers.get("x-lab-admin-token", "")
    if not provided:
        return False
    return hmac.compare_digest(hashlib.sha256(provided.encode("utf-8")).digest(), ADMIN_TOKEN_DIGEST)


@app.post("/admin/api/assets/{asset_name}")
async def admin_update_asset(asset_name: str, request: Request):
    if not admin_token_ok(request):
        with db() as conn:
            record_event(conn, "admin_auth_denied", asset_name[:64], {"reason": "missing_or_invalid_token"})
        return JSONResponse({"error": "unauthorized"}, status_code=401)
    if asset_name in APPROVED_PAYMENT_ASSETS:
        with db() as conn:
            record_event(conn, "admin_payment_asset_refused", asset_name, {"reason": "release_managed_asset"})
        return JSONResponse({"error": "forbidden"}, status_code=403)
    if asset_name not in ADMIN_EDITABLE_ASSETS:
        return JSONResponse({"error": "not_found"}, status_code=404)
    data = await read_payload(request)
    if data is None or not isinstance(data.get("body"), str) or len(data["body"]) > 2000:
        return JSONResponse({"error": "invalid_input"}, status_code=422)
    with db() as conn:
        cur = conn.execute(
            "UPDATE lab_page_assets SET body = %s, updated_at = now() WHERE asset_name = %s",
            (data["body"], asset_name),
        )
        if cur.rowcount != 1:
            return JSONResponse({"error": "not_found"}, status_code=404)
    return {"updated": asset_name}
