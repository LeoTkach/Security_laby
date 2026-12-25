#!/usr/bin/env python3
"""ЛР №2 (сервер): Python + cryptography, RSA-2048 двостороннє шифрування."""

import base64
import json
from flask import Flask, jsonify, render_template_string, request
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

app = Flask(__name__)

# Серверна пара RSA-2048
SERVER_PRIV = rsa.generate_private_key(public_exponent=65537, key_size=2048)
SERVER_PUB_PEM = SERVER_PRIV.public_key().public_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PublicFormat.SubjectPublicKeyInfo,
).decode("ascii")

USERS = {
    "leonid": "19082004",
    "admin": "nure_admin_2026",
}

WEB_HTML = """<!doctype html>
<html lang="uk">
<head>
<meta charset="utf-8">
<title>ЛР №2 — RSA-2048 клієнт-сервер</title>
<style>
  body { font-family: -apple-system, sans-serif; background: #f4f6f9; color: #1d2430; padding: 24px; margin: 0; }
  .wrap { max-width: 900px; margin: 0 auto; }
  .card { background: #fff; border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,.06); padding: 20px 24px; margin-bottom: 16px; }
  h1 { font-size: 20px; margin: 0 0 6px; }
  .sub { color: #5b6577; font-size: 13px; margin-bottom: 14px; }
  label { display: block; font-size: 13px; font-weight: 600; margin: 10px 0 4px; }
  input, textarea { width: 100%; box-sizing: border-box; font-family: Menlo, monospace; font-size: 12px; padding: 8px; border: 1px solid #cfd6e1; border-radius: 6px; }
  button { margin-top: 12px; background: #2563eb; color: #fff; border: 0; padding: 9px 16px; border-radius: 6px; font-weight: 600; cursor: pointer; }
  pre { background: #1e2430; color: #d7e2f1; padding: 12px; border-radius: 6px; font-size: 12px; overflow-x: auto; white-space: pre-wrap; word-break: break-all; }
  .ok { color: #065f46; background: #ecfdf5; border: 1px solid #a7f3d0; padding: 10px; border-radius: 6px; font-weight: 600; }
</style>
</head>
<body>
<div class="wrap">
  <div class="card">
    <h1>Двосторонній RSA-2048 обмін (Python cryptography ↔ WebCrypto / Node.js)</h1>
    <div class="sub">Лабораторна робота №2 • Ключі 2048 біт, OAEP-SHA256, зашифровані запит і відповідь</div>
    <label>Логін</label><input id="login" value="leonid">
    <label>Пароль</label><input id="password" type="password" value="19082004">
    <button onclick="sendAuth()">Згенерувати ключі клієнта та увійти</button>
    <div id="res" style="margin-top:14px"></div>
    <label>Журнал зашифрованого обміну:</label>
    <pre id="log">Натисніть кнопку для генерації пари RSA-2048 у браузері (WebCrypto API)...</pre>
  </div>
</div>
<script>
function pemToBuf(pem) {
  const b64 = pem.replace(/-----[^-]+-----/g, '').replace(/\\s+/g, '');
  const bin = atob(b64);
  const buf = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
  return buf.buffer;
}
function bufToB64(buf) {
  const bytes = new Uint8Array(buf);
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}
function b64ToBuf(b64) {
  const bin = atob(b64);
  const buf = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
  return buf.buffer;
}
async function sendAuth() {
  const log = [];
  const kp = await crypto.subtle.generateKey(
    {name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1,0,1]), hash: 'SHA-256'},
    true, ['encrypt', 'decrypt']
  );
  const cliSpki = bufToB64(await crypto.subtle.exportKey('spki', kp.publicKey));
  const cliPem = '-----BEGIN PUBLIC KEY-----\\n' + cliSpki.match(/.{1,64}/g).join('\\n') + '\\n-----END PUBLIC KEY-----';
  log.push('[1] Згенеровано клієнтський ключ RSA-2048 (WebCrypto)');

  const pubResp = await fetch('/api/pubkey').then(r => r.json());
  const srvPub = await crypto.subtle.importKey(
    'spki', pemToBuf(pubResp.public_key), {name: 'RSA-OAEP', hash: 'SHA-256'}, false, ['encrypt']
  );
  log.push('[2] Отримано публічний ключ сервера (Python cryptography, 2048 біт)');

  const payload = JSON.stringify({login: document.getElementById('login').value, password: document.getElementById('password').value});
  const encReq = await crypto.subtle.encrypt({name: 'RSA-OAEP'}, srvPub, new TextEncoder().encode(payload));
  const encReqB64 = bufToB64(encReq);
  log.push('[3] Зашифрований запит -> сервер: ' + encReqB64.slice(0, 72) + '...');

  const authResp = await fetch('/api/auth', {
    method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({ciphertext: encReqB64, client_public_key: cliPem})
  }).then(r => r.json());
  log.push('[4] Зашифрована відповідь <- сервер: ' + authResp.ciphertext.slice(0, 72) + '...');

  const decBuf = await crypto.subtle.decrypt({name: 'RSA-OAEP'}, kp.privateKey, b64ToBuf(authResp.ciphertext));
  const decJson = JSON.parse(new TextDecoder().decode(decBuf));
  log.push('[5] Розшифровано клієнтом: ' + JSON.stringify(decJson));

  document.getElementById('log').textContent = log.join('\\n');
  document.getElementById('res').innerHTML = `<div class="ok">${decJson.status}: ${decJson.message} (token=${decJson.token || '-'})</div>`;
}
</script>
</body>
</html>"""


@app.get("/")
def index():
    return render_template_string(WEB_HTML)


@app.get("/api/pubkey")
def pubkey():
    return jsonify({
        "algorithm": "RSA-OAEP-SHA256",
        "key_size_bits": 2048,
        "server_stack": "Python / cryptography",
        "public_key": SERVER_PUB_PEM,
    })


@app.post("/api/auth")
def auth():
    data = request.get_json(force=True)
    enc_bytes = base64.b64decode(data["ciphertext"])
    client_pem = data["client_public_key"].encode("ascii")

    plain = SERVER_PRIV.decrypt(
        enc_bytes,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    creds = json.loads(plain.decode("utf-8"))
    login = creds.get("login", "")
    password = creds.get("password", "")
    if USERS.get(login) == password:
        reply = {
            "status": "OK",
            "message": f"Автентифікація успішна для користувача {login}",
            "token": base64.urlsafe_b64encode(f"session:{login}:nure".encode()).decode(),
        }
    else:
        reply = {
            "status": "DENIED",
            "message": "Невірний логін або пароль",
            "token": None,
        }

    client_pub = serialization.load_pem_public_key(client_pem)
    enc_reply = client_pub.encrypt(
        json.dumps(reply, ensure_ascii=False).encode("utf-8"),
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    return jsonify({
        "ciphertext": base64.b64encode(enc_reply).decode("ascii"),
        "server_stack": "Python / cryptography",
    })


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5052, debug=False)
