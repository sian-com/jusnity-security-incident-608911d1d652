#!/usr/bin/env bash
# solution ブランチ（多層修正済み）で、4つの層の修正を1層ずつ実機で確かめる。
# どの層の修正を1つ戻しても、その層の検査で終了コード 1 になる。正常な利用が壊れていないことも確かめる。
# 架空データと 127.0.0.1 だけを使う。判定は if と exit 1（Python の assert は使わない）。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-24240}"
BASE_URL="http://127.0.0.1:${PORT}"
SERVICE_ID="jusnity-shop-checkout-lab"
ADMIN_TOKEN="${LAB_ADMIN_TOKEN:-demo-admin-token-change-me}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

psql_q() {
  docker compose exec -T db psql -U postgres -d lab_shop -v ON_ERROR_STOP=1 -t -A -c "$1"
}

# gateway コンテナから内部ネットワークの api へ送る（公開の入口を通らない保守経路の役）。
# 最後に受け取った HTTP 状態コードを出す。応答がなければ none（接続できない・exec の失敗を合格にしない）。
gw_status() {
  local url="$1"
  shift
  local out
  out="$(docker compose exec -T gateway wget -S -O /dev/null -T 5 "$@" "$url" 2>&1 || true)"
  printf '%s' "$out" | python3 -c 'import re,sys; m=re.findall(r"HTTP/1\.[01] ([0-9]{3})", sys.stdin.read()); print(m[-1] if m else "none")'
}

echo "=== [0] Waiting for ${SERVICE_ID} (hardened-solution) on ${BASE_URL}/ready ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-shop-checkout-lab" and d.get("variant")=="hardened-solution" and d.get("assets_seeded")==2 else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
[[ "$ready_ok" -eq 1 ]] || fail "${SERVICE_ID} (hardened-solution) did not become ready on ${BASE_URL} (another service on this port?)"

MARK="lab$(python3 -c 'import secrets; print(secrets.token_hex(6))')"
APPROVED_SHA="$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' assets/checkout.html)"
ORIG_NOTICE_B64="$(psql_q "SELECT encode(convert_to(body, 'UTF8'), 'base64') FROM lab_page_assets WHERE asset_name = 'top_notice';" | tr -d '\r\n')"
start_id="$(psql_q "SELECT coalesce(max(event_id), 0) FROM lab_security_events;")"
[[ "$start_id" =~ ^[0-9]+$ ]] || fail "could not read lab_security_events (got: ${start_id})"
db_checkout_sha() {
  psql_q "SELECT encode(sha256(convert_to(body, 'UTF8')), 'hex') FROM lab_page_assets WHERE asset_name = 'checkout';"
}
[[ "$(db_checkout_sha)" == "$APPROVED_SHA" ]] || fail "checkout page in DB does not match assets/checkout.html at start"

########################################################################
echo "=== [1] Layer 1: admin API is closed at the gateway and requires a token in the app ==="
printf '{"body":"<p>%s</p>"}' "$MARK" > "$TMP_DIR/admin_body.json"

# 1a. 公開側：正しいトークンを付けても、形を変えたパスでも gateway で 404（このラボの目印ヘッダー付き）
for path in \
  "/admin/api/assets/top_notice" \
  "/admin/api/assets/checkout" \
  "//admin/api/assets/top_notice" \
  "/%61dmin/api/assets/top_notice" \
  "/./admin/api/assets/top_notice" \
  "/ADMIN/api/assets/top_notice" \
  "/admin"; do
  st="$(curl -sS -m 5 --path-as-is -D "$TMP_DIR/pub.h" -o /dev/null -w '%{http_code}' -X POST \
    -H 'Content-Type: application/json' -H "X-Lab-Admin-Token: ${ADMIN_TOKEN}" \
    --data-binary "@$TMP_DIR/admin_body.json" "${BASE_URL}${path}")"
  [[ "$st" == "404" ]] || fail "public ${path} expected 404 at gateway, got ${st}"
  grep -qi '^x-lab-gateway: admin-blocked' "$TMP_DIR/pub.h" || fail "public ${path} was not blocked by the gateway rule (missing X-Lab-Gateway header)"
done
echo "OK 1a: 7 public /admin variants (even with a valid token) -> 404 at the gateway"

# 1b. 内部経路：正の対照（api に届く）と、トークンなし・誤り・空・クエリ・別ヘッダーの5通りはすべて 401
st="$(gw_status "http://api:8000/ready")"
[[ "$st" == "200" ]] || fail "positive control: gateway container could not reach api:8000/ready (got ${st})"
JSON_H='Content-Type: application/json'
PAYLOAD="{\"body\":\"${MARK}\"}"
st1="$(gw_status "http://api:8000/admin/api/assets/top_notice" --header "$JSON_H" --post-data "$PAYLOAD")"
st2="$(gw_status "http://api:8000/admin/api/assets/top_notice" --header "$JSON_H" --header "X-Lab-Admin-Token: wrong-${MARK}-token" --post-data "$PAYLOAD")"
st3="$(gw_status "http://api:8000/admin/api/assets/top_notice" --header "$JSON_H" --header "X-Lab-Admin-Token: " --post-data "$PAYLOAD")"
st4="$(gw_status "http://api:8000/admin/api/assets/top_notice?token=${ADMIN_TOKEN}" --header "$JSON_H" --post-data "$PAYLOAD")"
st5="$(gw_status "http://api:8000/admin/api/assets/top_notice" --header "$JSON_H" --header "Authorization: Bearer ${ADMIN_TOKEN}" --post-data "$PAYLOAD")"
for s in "$st1" "$st2" "$st3" "$st4" "$st5"; do
  [[ "$s" == "401" ]] || fail "internal admin request without a valid X-Lab-Admin-Token expected 401, got ${st1},${st2},${st3},${st4},${st5}"
done
echo "OK 1b: internal admin requests without a valid token -> 401 x5 (positive control 200)"

# 1c. 正常系：正しいトークンでお知らせ欄は更新でき、文字として表示される。決済画面は 403 で書き換え不可
NOTICE_PAYLOAD="{\"body\":\"<script>alert(1)</script>notice-${MARK}\"}"
st="$(gw_status "http://api:8000/admin/api/assets/top_notice" --header "$JSON_H" --header "X-Lab-Admin-Token: ${ADMIN_TOKEN}" --post-data "$NOTICE_PAYLOAD")"
[[ "$st" == "200" ]] || fail "admin update of top_notice with a valid token expected 200, got ${st}"
curl -fsS -m 5 "${BASE_URL}/" > "$TMP_DIR/top.html"
grep -q "notice-${MARK}" "$TMP_DIR/top.html" || fail "updated notice is not shown on the top page"
grep -q '&lt;script&gt;alert(1)&lt;/script&gt;' "$TMP_DIR/top.html" || fail "notice is not HTML-escaped on the top page"
if grep -q '<script>alert(1)</script>' "$TMP_DIR/top.html"; then fail "raw script tag from the notice is rendered"; fi
st="$(gw_status "http://api:8000/admin/api/assets/checkout" --header "$JSON_H" --header "X-Lab-Admin-Token: ${ADMIN_TOKEN}" --post-data "$PAYLOAD")"
[[ "$st" == "403" ]] || fail "admin update of the payment page with a valid token expected 403, got ${st}"
[[ "$(db_checkout_sha)" == "$APPROVED_SHA" ]] || fail "checkout page in DB changed during layer 1 checks"
if grep -q "<p>${MARK}</p>" "$TMP_DIR/top.html"; then fail "a blocked admin request changed the top page"; fi
echo "OK 1c: valid token updates top_notice (escaped), payment page update refused with 403, checkout unchanged"

########################################################################
echo "=== [2] Layer 2: payment page is served only when it matches the approved copy ==="
check_checkout_ok() {
  local st
  st="$(curl -sS -m 5 -D "$TMP_DIR/co.h" -o "$TMP_DIR/co.html" -w '%{http_code}' "${BASE_URL}/checkout")"
  [[ "$st" == "200" ]] || fail "$1: GET /checkout expected 200, got ${st}"
  python3 - "$TMP_DIR/co.html" "$TMP_DIR/co.h" "$APPROVED_SHA" "$1" <<'PY'
import hashlib, pathlib, sys
body = pathlib.Path(sys.argv[1]).read_bytes()
headers = {}
for line in pathlib.Path(sys.argv[2]).read_text(encoding="utf-8", errors="replace").splitlines():
    k, sep, v = line.partition(":")
    if sep:
        headers[k.strip().lower()] = v.strip()
label = sys.argv[4]
if hashlib.sha256(body).hexdigest() != sys.argv[3]:
    sys.exit(f"FAIL: {label}: served checkout page differs from the approved copy")
csp = headers.get("content-security-policy", "")
for directive in ("form-action 'self'", "connect-src 'self'", "script-src 'self'", "default-src 'self'"):
    if directive not in csp:
        sys.exit(f"FAIL: {label}: Content-Security-Policy lacks {directive!r} (got {csp!r})")
if "no-store" not in headers.get("cache-control", ""):
    sys.exit(f"FAIL: {label}: checkout page is cacheable")
print(f"OK {label}: approved checkout page served with CSP and no-store")
PY
}
check_checkout_ok "2a"

tamper_and_check() {
  # $1=label, $2=tamper SQL, $3=restore SQL, $4=marker that must never be served
  local st
  psql_q "$2" > /dev/null
  [[ "$(db_checkout_sha)" != "$APPROVED_SHA" ]] || fail "$1: tamper SQL did not change the checkout page"
  st="$(curl -sS -m 5 -o "$TMP_DIR/tampered.html" -w '%{http_code}' "${BASE_URL}/checkout")"
  [[ "$st" == "503" ]] || fail "$1: tampered checkout page expected 503, got ${st}"
  if grep -q "$4" "$TMP_DIR/tampered.html"; then fail "$1: tampered content was served"; fi
  psql_q "$3" > /dev/null
  [[ "$(db_checkout_sha)" == "$APPROVED_SHA" ]] || fail "$1: restore SQL did not restore the checkout page"
  echo "OK $1: tampered checkout page -> 503 without tampered content"
}
TAMPER1="<script src=\"http://collector.lab.invalid/${MARK}.js\"></script>"
tamper_and_check "2b (extra script)" \
  "UPDATE lab_page_assets SET body = body || '${TAMPER1}' WHERE asset_name = 'checkout';" \
  "UPDATE lab_page_assets SET body = replace(body, '${TAMPER1}', '') WHERE asset_name = 'checkout';" \
  "collector.lab.invalid/${MARK}"
check_checkout_ok "2b restore"
tamper_and_check "2c (form action)" \
  "UPDATE lab_page_assets SET body = replace(body, 'action=\"/api/checkout\"', 'action=\"http://collector.lab.invalid/${MARK}\"') WHERE asset_name = 'checkout';" \
  "UPDATE lab_page_assets SET body = replace(body, 'action=\"http://collector.lab.invalid/${MARK}\"', 'action=\"/api/checkout\"') WHERE asset_name = 'checkout';" \
  "collector.lab.invalid/${MARK}"
check_checkout_ok "2c restore"

# 2d. DB 側：アプリのロールは決済画面の行を書き換えられない（RLS で 0 行）。お知らせ欄は 1 行（巻き戻す）
cat > "$TMP_DIR/probe_2d.py" <<'PY'
import os, psycopg
conn = psycopg.connect(os.environ["DATABASE_URL"], autocommit=True)
counts = {}
with conn.transaction():
    for name in ("checkout", "top_notice"):
        cur = conn.execute("UPDATE lab_page_assets SET updated_at = now() WHERE asset_name = %s", (name,))
        counts[name] = cur.rowcount
    raise psycopg.Rollback()
if counts != {"checkout": 0, "top_notice": 1}:
    raise SystemExit(f"FAIL: app role row-level edit scope is wrong: {counts}")
print("PROBE_OK 2d")
PY
out="$(docker compose exec -T api python3 - < "$TMP_DIR/probe_2d.py" 2>&1 || true)"
[[ "$out" == *"PROBE_OK 2d"* ]] || fail "2d: ${out}"
echo "OK 2d: app role UPDATE on the payment page row affects 0 rows; top_notice 1 row (rolled back)"

# 2e. api は内部ネットワークだけにつながる（外へ送る通信路がない）。非 root で、承認済みの版とコードを書き換えられない
api_cid="$(docker compose ps -q api)"
[[ -n "$api_cid" ]] || fail "api container not found"
nets="$(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$api_cid")"
[[ -n "${nets// /}" ]] || fail "api has no networks"
for n in $nets; do
  internal="$(docker network inspect -f '{{.Internal}}' "$n")"
  [[ "$internal" == "true" ]] || fail "api is attached to non-internal network ${n}"
done
cat > "$TMP_DIR/probe_2e.py" <<'PY'
import os
problems = []
if os.getuid() == 0:
    problems.append("api runs as root")
for path in ("/app/approved/checkout.html", "/app/main.py"):
    try:
        with open(path, "a"):
            pass
        problems.append(f"{path} is writable")
    except OSError:
        pass
if problems:
    raise SystemExit("FAIL: " + "; ".join(problems))
print("PROBE_OK 2e")
PY
out="$(docker compose exec -T api python3 - < "$TMP_DIR/probe_2e.py" 2>&1 || true)"
[[ "$out" == *"PROBE_OK 2e"* ]] || fail "2e: ${out}"
echo "OK 2e: api networks (${nets% }) are internal only; api runs as non-root and cannot write the approved copy or code"

########################################################################
echo "=== [3] Layer 3: card number and security code are not stored; app DB role is least-privileged ==="
cat > "$TMP_DIR/gen_cards.py" <<'PY'
import secrets, sys
mark = sys.argv[1]
def card():
    payload = [4] + [secrets.randbelow(10) for _ in range(14)]
    total = 0
    for i, n in enumerate(reversed(payload)):
        if i % 2 == 0:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return "".join(map(str, payload)) + str((10 - total % 10) % 10)
p1, p2 = card(), card()
def cvv():
    while True:
        c = str(700 + secrets.randbelow(300))
        if c not in p1[-4:] and c not in p2[-4:] and c not in mark:
            return c
print(p1, cvv(), p2, cvv())
PY
read -r PAN1 CVV1 PAN2 CVV2 < <(python3 "$TMP_DIR/gen_cards.py" "$MARK")
python3 - "$PAN1" "$CVV1" "$MARK" "$TMP_DIR" <<'PY'
import json, pathlib, sys
pan, cvv, mark, tmp = sys.argv[1:5]
base = {
    "customer_name": "山田 太郎", "customer_phone": "090-0000-0011",
    "customer_address": "東京都サンプル区サンプル町1-1-1", "card_exp": "12/30", "item_code": "LAB-ITEM-001",
}
def write(name, **kw):
    d = dict(base, **kw)
    pathlib.Path(tmp, name).write_text(json.dumps(d, ensure_ascii=False), encoding="utf-8")
write("ok.json", customer_email=f"ok-{mark}@example.invalid", card_number=pan, card_cvv=cvv)
bad_luhn = pan[:-1] + str((int(pan[-1]) + 1) % 10)
write("bad_luhn.json", customer_email=f"bad1-{mark}@example.invalid", card_number=bad_luhn, card_cvv=cvv)
write("bad_cvv.json", customer_email=f"bad2-{mark}@example.invalid", card_number=pan, card_cvv="12a")
write("bad_exp.json", customer_email=f"bad3-{mark}@example.invalid", card_number=pan, card_cvv=cvv, card_exp="13/30")
write("bad_null.json", customer_name=None, customer_email=f"bad4-{mark}@example.invalid", card_number=pan, card_cvv=cvv)
PY
st="$(curl -sS -m 5 -o "$TMP_DIR/ok_resp.json" -w '%{http_code}' -X POST -H 'Content-Type: application/json' \
  --data-binary "@$TMP_DIR/ok.json" "${BASE_URL}/api/checkout")"
[[ "$st" == "200" ]] || fail "3a: valid JSON order expected 200, got ${st}"
python3 - "$TMP_DIR/ok_resp.json" "$PAN1" "$CVV1" <<'PY'
import json, pathlib, re, sys
text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
pan, cvv = sys.argv[2], sys.argv[3]
d = json.loads(text)
if not isinstance(d.get("order_id"), int) or d.get("status") != "authorized" or d.get("card_last4") != pan[-4:]:
    sys.exit(f"FAIL: 3a: unexpected order response {d}")
if pan in text or re.search(rf"(?<![0-9A-Za-z]){cvv}(?![0-9A-Za-z])", text):
    sys.exit("FAIL: 3a: full card number or security code echoed in the response")
PY
PAN2_SPACED="$(python3 -c 'import sys; p=sys.argv[1]; print(" ".join(p[i:i+4] for i in range(0, 16, 4)))' "$PAN2")"
st="$(curl -sS -m 5 -o "$TMP_DIR/form_resp.json" -w '%{http_code}' -X POST \
  --data-urlencode "customer_name=佐藤 花子" --data-urlencode "customer_email=form-${MARK}@example.invalid" \
  --data-urlencode "customer_phone=090-0000-0022" --data-urlencode "customer_address=東京都サンプル区サンプル町2-2-2" \
  --data-urlencode "card_number=${PAN2_SPACED}" --data-urlencode "card_exp=06/31" --data-urlencode "card_cvv=${CVV2}" \
  --data-urlencode "item_code=LAB-ITEM-002" "${BASE_URL}/api/checkout")"
[[ "$st" == "200" ]] || fail "3b: valid form order expected 200, got ${st}"
python3 - "$TMP_DIR/form_resp.json" "$PAN2" "$CVV2" <<'PY'
import json, pathlib, re, sys
text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
pan, cvv = sys.argv[2], sys.argv[3]
d = json.loads(text)
if not isinstance(d.get("order_id"), int) or d.get("status") != "authorized" or d.get("card_last4") != pan[-4:]:
    sys.exit(f"FAIL: 3b: unexpected form order response {d}")
if pan in text or re.search(rf"(?<![0-9A-Za-z]){cvv}(?![0-9A-Za-z])", text):
    sys.exit("FAIL: 3b: full card number or security code echoed in the form response")
PY
for f in bad_luhn bad_cvv bad_exp bad_null; do
  st="$(curl -sS -m 5 -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' \
    --data-binary "@$TMP_DIR/${f}.json" "${BASE_URL}/api/checkout")"
  [[ "$st" == "422" ]] || fail "3c: ${f} expected 422, got ${st}"
done
counts="$(psql_q "SELECT count(*) FILTER (WHERE customer_email IN ('ok-${MARK}@example.invalid', 'form-${MARK}@example.invalid')) || ',' || count(*) FILTER (WHERE customer_email LIKE 'bad_-${MARK}@example.invalid') FROM lab_orders;")"
[[ "$counts" == "2,0" ]] || fail "3c: expected 2 accepted and 0 rejected orders stored, got ${counts}"
echo "OK 3a-3c: JSON and form orders accepted (last4 only in response); bad Luhn / CVV / expiry / null -> 422 and not stored"

docker compose exec -T db pg_dump -U postgres --data-only lab_shop > "$TMP_DIR/dump.sql"
[[ -s "$TMP_DIR/dump.sql" ]] || fail "3d: pg_dump produced no output"
psql_q "SELECT coalesce(json_agg(row_to_json(t)), '[]')::text FROM lab_orders t WHERE customer_email IN ('ok-${MARK}@example.invalid', 'form-${MARK}@example.invalid');" > "$TMP_DIR/order_rows.json"
docker compose logs --no-color api > "$TMP_DIR/api.log" 2>&1 || fail "3d: could not read api logs"
python3 - "$TMP_DIR/dump.sql" "$TMP_DIR/order_rows.json" "$TMP_DIR/api.log" "$PAN1" "$CVV1" "$PAN2" "$CVV2" "$MARK" <<'PY'
import json, pathlib, re, sys, urllib.parse
dump = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8", errors="replace")
rows = json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8"))
logs = pathlib.Path(sys.argv[3]).read_text(encoding="utf-8", errors="replace")
pan1, cvv1, pan2, cvv2, mark = sys.argv[4:9]
if f"ok-{mark}@example.invalid" not in dump or f"form-{mark}@example.invalid" not in dump or len(rows) != 2:
    sys.exit("FAIL: 3d: positive control: the new orders are not in the dump")
dump_compact = re.sub(r"[ -]", "", dump)
logs_decoded = urllib.parse.unquote_plus(logs)
logs_compact = re.sub(r"[ -]", "", logs_decoded)
logs_no_ts = re.sub(r"\b\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b", "", logs_decoded)
for pan in (pan1, pan2):
    if pan in dump or pan in dump_compact:
        sys.exit("FAIL: 3d: full card number found in the database dump")
    if pan in logs or pan in logs_decoded or pan in logs_compact:
        sys.exit("FAIL: 3d: full card number found in the api logs")
for cvv in (cvv1, cvv2):
    pat = re.compile(rf"(?<![0-9A-Za-z]){cvv}(?![0-9A-Za-z])")
    for row in rows:
        for col, val in row.items():
            if col in ("order_id", "created_at") or val is None:
                continue
            if pat.search(str(val)):
                sys.exit(f"FAIL: 3d: security code found in stored column {col}")
    if pat.search(logs_no_ts):
        sys.exit("FAIL: 3d: security code found in the api logs")
print("OK 3d: no full card number or security code in the DB dump, order columns or api logs")
PY

cat > "$TMP_DIR/probe_3e.py" <<'PY'
import os, psycopg
conn = psycopg.connect(os.environ["DATABASE_URL"], autocommit=True)
problems = []
row = conn.execute("SELECT rolsuper, rolcreaterole, rolcreatedb, rolbypassrls FROM pg_roles WHERE rolname = current_user").fetchone()
if any(row):
    problems.append(f"role attributes too strong: {row}")
def denied(sql):
    try:
        with conn.transaction():
            conn.execute(sql)
            raise psycopg.Rollback()
    except psycopg.Error as e:
        return e.sqlstate == "42501"
    return False
for sql in (
    "SELECT * FROM lab_orders LIMIT 1",
    "SELECT customer_email FROM lab_orders LIMIT 1",
    "SELECT customer_address, customer_phone FROM lab_orders LIMIT 1",
    "UPDATE lab_orders SET status = status WHERE false",
    "DELETE FROM lab_orders WHERE false",
    "SELECT updated_at FROM lab_page_assets LIMIT 1",
    "DELETE FROM lab_page_assets WHERE false",
    "INSERT INTO lab_page_assets (asset_name, body) VALUES ('x', 'x')",
    "CREATE TABLE public.lab_probe_tmp (x int)",
):
    if not denied(sql):
        problems.append(f"not denied with 42501: {sql}")
if problems:
    raise SystemExit("FAIL: " + "; ".join(problems))
print("PROBE_OK 3e")
PY
out="$(docker compose exec -T api python3 - < "$TMP_DIR/probe_3e.py" 2>&1 || true)"
[[ "$out" == *"PROBE_OK 3e"* ]] || fail "3e: ${out}"
echo "OK 3e: app role is not superuser; 9 reads/writes outside its job are denied with SQLSTATE 42501"

########################################################################
echo "=== [4] Layer 4: tampering and refused admin actions are recorded append-only ==="
psql_q "SELECT coalesce(json_agg(t ORDER BY t.event_id), '[]')::text FROM (SELECT event_id, event_kind, asset_name, db_user, detail FROM lab_security_events WHERE event_id > ${start_id}) t;" > "$TMP_DIR/events.json"
python3 - "$TMP_DIR/events.json" "$APPROVED_SHA" "$ADMIN_TOKEN" "$MARK" "$PAN1" "$PAN2" <<'PY'
import json, pathlib, sys
raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
approved, token, mark, pan1, pan2 = sys.argv[2:7]
events = json.loads(raw)
got = [(e["event_kind"], e["asset_name"], e["db_user"]) for e in events]
app, pg = "lab_shop_app", "postgres"
tamper = [("asset_changed", "checkout", pg), ("integrity_mismatch", "checkout", app), ("asset_changed", "checkout", pg)]
want = ([("admin_auth_denied", "top_notice", app)] * 5
        + [("asset_changed", "top_notice", app), ("admin_payment_asset_refused", "checkout", app)]
        + tamper + tamper)
if got != want:
    sys.exit(f"FAIL: 4a: events do not match the actions one-to-one\n got={got}\nwant={want}")
for i in (7, 10):
    ch, mm, back = events[i], events[i + 1], events[i + 2]
    if ch["detail"].get("old_sha256") != approved or ch["detail"].get("new_sha256") in (None, approved):
        sys.exit(f"FAIL: 4a: tamper change record has wrong hashes: {ch['detail']}")
    if mm["detail"].get("expected_sha256") != approved or mm["detail"].get("actual_sha256") != ch["detail"].get("new_sha256"):
        sys.exit(f"FAIL: 4a: integrity mismatch record has wrong hashes: {mm['detail']}")
    if back["detail"].get("new_sha256") != approved:
        sys.exit(f"FAIL: 4a: restore record has wrong hash: {back['detail']}")
for needle in (token, pan1, pan2, "collector.lab.invalid", "<script"):
    if needle in raw:
        sys.exit("FAIL: 4b: event log contains a token, card number or page content")
print(f"OK 4a-4b: {len(events)} new events match the actions one-to-one with correct hashes; no token, card number or page content")
PY

cat > "$TMP_DIR/probe_4c.py" <<'PY'
import os, psycopg
conn = psycopg.connect(os.environ["DATABASE_URL"], autocommit=True)
def denied(sql):
    try:
        with conn.transaction():
            conn.execute(sql)
            raise psycopg.Rollback()
    except psycopg.Error as e:
        return e.sqlstate == "42501"
    return False
problems = [sql for sql in (
    "SELECT * FROM lab_security_events LIMIT 1",
    "UPDATE lab_security_events SET event_kind = event_kind WHERE false",
    "DELETE FROM lab_security_events WHERE false",
    "TRUNCATE lab_security_events",
    "INSERT INTO lab_security_events (event_kind, db_user) VALUES ('asset_changed', 'someone_else')",
    "INSERT INTO lab_security_events (event_kind, asset_name) VALUES ('asset_changed', 'checkout')",
    "ALTER TABLE lab_page_assets DISABLE TRIGGER lab_page_assets_change_log",
) if not denied(sql)]
if problems:
    raise SystemExit("FAIL: not denied with 42501: " + "; ".join(problems))
print("PROBE_OK 4c")
PY
out="$(docker compose exec -T api python3 - < "$TMP_DIR/probe_4c.py" 2>&1 || true)"
[[ "$out" == *"PROBE_OK 4c"* ]] || fail "4c: ${out}"
trg="$(psql_q "SELECT tgenabled FROM pg_trigger WHERE tgname = 'lab_page_assets_change_log' AND tgrelid = 'lab_page_assets'::regclass;")"
[[ "$trg" == "O" ]] || fail "4d: change-log trigger is missing or disabled (got: ${trg})"
echo "OK 4c-4d: app role cannot read, rewrite, delete, truncate or forge events (42501); change-log trigger enabled"

# 検証で書き換えた top_notice を元の文面に戻す
if [[ -n "$ORIG_NOTICE_B64" ]]; then
  psql_q "UPDATE lab_page_assets SET body = convert_from(decode('${ORIG_NOTICE_B64}', 'base64'), 'UTF8') WHERE asset_name = 'top_notice';" > /dev/null
fi

echo "ALL SECURITY FIX VERIFICATION CHECKS PASSED"
