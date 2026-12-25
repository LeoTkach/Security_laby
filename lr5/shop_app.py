#!/usr/bin/env python3
"""ЛР №5: інтернет-магазин із платіжною формою LiqPay (підпис SHA-1 + Base64), callback і OAuth2."""

import base64
import hashlib
import hmac
import json
import secrets
from flask import Flask, jsonify, redirect, render_template_string, request, session, url_for

app = Flask(__name__)
app.secret_key = secrets.token_hex(16)

# Тестові (sandbox) ключі для демонстрації підпису LiqPay
PUBLIC_KEY = "sandbox_i85619947526"
PRIVATE_KEY = "sandbox_secret_key_nure_2026"

INVENTORY = {
    "zaz968": {"name": "ЗАЗ-968 (Запорожець)", "price": 45000.00, "currency": "UAH", "stock": 3},
    "luaz969": {"name": "ЛуАЗ-969М", "price": 62000.00, "currency": "UAH", "stock": 2},
}
ORDERS: dict[str, dict] = {}
CALLBACK_LOG: list[dict] = []


def liqpay_request_signature(amount: str, currency: str, order_id: str, ptype: str,
                             description: str, result_url: str, server_url: str) -> str:
    raw = (
        PRIVATE_KEY + amount + currency + PUBLIC_KEY + order_id
        + ptype + description + result_url + server_url
    ).encode("utf-8")
    return base64.b64encode(hashlib.sha1(raw).digest()).decode("ascii")


def liqpay_callback_signature(amount: str, currency: str, order_id: str, ptype: str,
                              description: str, status: str, transaction_id: str, sender_phone: str) -> str:
    raw = (
        PRIVATE_KEY + amount + currency + PUBLIC_KEY + order_id
        + ptype + description + status + transaction_id + sender_phone
    ).encode("utf-8")
    return base64.b64encode(hashlib.sha1(raw).digest()).decode("ascii")


HTML = """<!doctype html>
<html lang="uk">
<head>
<meta charset="utf-8">
<title>ЛР №5 — Платіжна форма LiqPay Sandbox + OAuth2</title>
<style>
  body { font-family: -apple-system, sans-serif; background: #f4f6f9; color: #1d2430; padding: 24px; margin: 0; }
  .wrap { max-width: 960px; margin: 0 auto; }
  .card { background: #fff; border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,.06); padding: 20px 24px; margin-bottom: 16px; }
  h1 { font-size: 20px; margin: 0 0 6px; }
  .sub { color: #5b6577; font-size: 13px; margin-bottom: 14px; }
  .grid { display: grid; grid-template-columns: 1fr 1fr; gap: 14px; }
  .item { border: 1px solid #e2e8f0; border-radius: 8px; padding: 14px; background: #f8fafc; }
  .price { font-size: 18px; font-weight: 700; color: #0f766e; margin: 6px 0; }
  button { background: #2563eb; color: #fff; border: 0; padding: 8px 14px; border-radius: 6px; font-weight: 600; cursor: pointer; margin-right: 6px; margin-top: 6px; }
  button.fail { background: #b91c1c; }
  button.oauth { background: #111827; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; font-family: Menlo, monospace; }
  th, td { border-bottom: 1px solid #e5e9f0; padding: 6px 8px; text-align: left; }
  th { background: #f8fafc; font-family: -apple-system, sans-serif; }
  .ok { color: #065f46; font-weight: 600; }
  .bad { color: #991b1b; font-weight: 600; }
</style>
</head>
<body>
<div class="wrap">
  <div class="card">
    <h1>Магазин автокласики • Платіжна форма LiqPay (Sandbox)</h1>
    <div class="sub">Лабораторна робота №5 • Перевірка підпису Base64(SHA-1(...)) • Захист від повторного списання • OAuth2</div>
    <div>
      {% if user %}
        <span class="ok">OAuth2 сесія активна: {{ user }}</span>
        <a href="/logout" style="margin-left:12px;font-size:13px">Вийти</a>
      {% else %}
        <a href="/oauth/login"><button class="oauth">Увійти через OAuth2 (Sandbox)</button></a>
      {% endif %}
    </div>
  </div>
  <div class="card">
    <div class="grid">
      {% for key, item in inventory.items() %}
      <div class="item">
        <strong>{{ item.name }}</strong>
        <div class="price">{{ '%.2f'|format(item.price) }} {{ item.currency }}</div>
        <div>На складі: <strong>{{ item.stock }} шт.</strong></div>
        <form method="POST" action="/checkout/{{ key }}" style="display:inline">
          <input type="hidden" name="sim_status" value="success">
          <button type="submit">Оплатити (тест success)</button>
        </form>
        <form method="POST" action="/checkout/{{ key }}" style="display:inline">
          <input type="hidden" name="sim_status" value="failure">
          <button class="fail" type="submit">Оплатити (тест failure)</button>
        </form>
      </div>
      {% endfor %}
    </div>
  </div>
  <div class="card">
    <h1 style="font-size:16px">Журнал callback-сповіщень і перевірки підпису</h1>
    <table>
      <thead><tr><th>Order ID</th><th>Товар</th><th>Сума</th><th>Статус</th><th>Підпис</th><th>Залишок після</th></tr></thead>
      <tbody>
      {% for log in logs %}
      <tr>
        <td>{{ log.order_id }}</td><td>{{ log.item }}</td><td>{{ log.amount }} {{ log.currency }}</td>
        <td class="{{ 'ok' if log.status == 'success' else 'bad' }}">{{ log.status }}</td>
        <td class="{{ 'ok' if log.sig_ok else 'bad' }}">{{ 'VALID' if log.sig_ok else 'INVALID' }}</td>
        <td>{{ log.stock_after }} шт.</td>
      </tr>
      {% endfor %}
      </tbody>
    </table>
  </div>
</div>
</body>
</html>"""


@app.get("/")
def index():
    return render_template_string(
        HTML,
        user=session.get("user"),
        inventory=INVENTORY,
        logs=CALLBACK_LOG,
    )


@app.get("/oauth/login")
def oauth_login():
    state = secrets.token_urlsafe(12)
    session["oauth_state"] = state
    code = secrets.token_urlsafe(12)
    return redirect(url_for("oauth_callback", code=code, state=state))


@app.get("/oauth/callback")
def oauth_callback():
    if request.args.get("state") != session.get("oauth_state"):
        return "Invalid OAuth2 state", 400
    session["user"] = "leonid.tkach@nure.ua"
    return redirect("/")


@app.get("/logout")
def logout():
    session.clear()
    return redirect("/")


@app.post("/checkout/<item_key>")
def checkout(item_key: str):
    item = INVENTORY[item_key]
    order_id = f"ORD-{secrets.token_hex(3).upper()}"
    amount = f"{item['price']:.2f}"
    req_sig = liqpay_request_signature(
        amount, item["currency"], order_id, "buy", item["name"],
        "http://127.0.0.1:5055/", "http://127.0.0.1:5055/callback",
    )
    ORDERS[order_id] = {"item_key": item_key, "amount": amount, "currency": item["currency"], "req_sig": req_sig, "processed": False}
    sim_status = request.form.get("sim_status", "success")
    tx_id = str(40000000 + secrets.randbelow(99999))
    phone = "380951234567"
    cb_sig = liqpay_callback_signature(
        amount, item["currency"], order_id, "buy", item["name"], sim_status, tx_id, phone,
    )
    process_callback({
        "public_key": PUBLIC_KEY, "amount": amount, "currency": item["currency"],
        "description": item["name"], "type": "buy", "order_id": order_id,
        "status": sim_status, "transaction_id": tx_id, "sender_phone": phone, "signature": cb_sig,
    })
    return redirect("/")


def process_callback(payload: dict) -> tuple[bool, str]:
    order_id = payload["order_id"]
    expected = liqpay_callback_signature(
        payload["amount"], payload["currency"], order_id, payload["type"],
        payload["description"], payload["status"], payload["transaction_id"], payload["sender_phone"],
    )
    sig_ok = hmac.compare_digest(expected, payload["signature"])
    order = ORDERS.get(order_id)
    if not sig_ok or not order:
        CALLBACK_LOG.append({
            "order_id": order_id, "item": payload["description"], "amount": payload["amount"],
            "currency": payload["currency"], "status": payload["status"], "sig_ok": False, "stock_after": "-",
        })
        return False, "Невірний підпис або замовлення"
    if order["processed"]:
        return False, "Повторний callback проігноровано"
    order["processed"] = True
    item = INVENTORY[order["item_key"]]
    if payload["status"] == "success" and item["stock"] > 0:
        item["stock"] -= 1
    CALLBACK_LOG.append({
        "order_id": order_id, "item": item["name"], "amount": payload["amount"],
        "currency": payload["currency"], "status": payload["status"], "sig_ok": True, "stock_after": item["stock"],
    })
    return True, "OK"


@app.post("/callback")
def callback_endpoint():
    ok, msg = process_callback(request.form.to_dict() or request.get_json(force=True))
    return jsonify({"ok": ok, "message": msg}), (200 if ok else 400)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5055, debug=False)
