#!/usr/bin/env python3
"""ЛР №4: захищений чат (3+ користувачів) з обміном ключами Діффі-Хеллмана та AES-256-GCM."""

import base64
import hashlib
import os
import secrets
from datetime import datetime
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import Flask, jsonify, render_template_string, request

app = Flask(__name__)

# Стандартне просте число RFC 3526 (Group 14, 2048-bit MODP) та генератор g=2
PRIME_P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF",
    16,
)
GEN_G = 2


class DHPeer:
    def __init__(self, name: str):
        self.name = name
        self.priv = secrets.randbelow(PRIME_P - 3) + 2
        self.pub = pow(GEN_G, self.priv, PRIME_P)
        self.aes_key: bytes | None = None

    def set_shared_secret(self, shared_int: int):
        raw = shared_int.to_bytes((shared_int.bit_length() + 7) // 8, "big")
        self.aes_key = hashlib.sha256(raw).digest()

    def encrypt_msg(self, text: str) -> dict:
        nonce = os.urandom(12)
        aes = AESGCM(self.aes_key)
        ct = aes.encrypt(nonce, text.encode("utf-8"), None)
        return {
            "sender": self.name,
            "nonce": base64.b64encode(nonce).decode("ascii"),
            "ciphertext": base64.b64encode(ct).decode("ascii"),
            "time": datetime.now().strftime("%H:%M:%S"),
        }

    def decrypt_msg(self, packet: dict) -> str:
        aes = AESGCM(self.aes_key)
        pt = aes.decrypt(
            base64.b64decode(packet["nonce"]),
            base64.b64decode(packet["ciphertext"]),
            None,
        )
        return pt.decode("utf-8")


# Демонстраційна кімната на 3 учасників (Аліса, Боб, Чарлі) з груповим DH
def build_group_dh(names: list[str]) -> tuple[dict[str, DHPeer], int]:
    """Багатосторонній Діффі-Хеллман: спільний ключ g^(x1*x2*x3) mod p."""
    peers = {n: DHPeer(n) for n in names}
    order = list(peers.values())
    m = len(order)
    # Кожен учасник обчислює циклічно, передаючи проміжне значення сусідові
    ring_values = [p.pub for p in order]
    for _step in range(m - 1):
        new_vals = []
        for i in range(m):
            prev_val = ring_values[(i - 1) % m]
            new_vals.append(pow(prev_val, order[i].priv, PRIME_P))
        ring_values = new_vals
    for i, p in enumerate(order):
        p.set_shared_secret(ring_values[i])
    return peers, ring_values[0]


PEERS, SHARED_GROUP_SECRET = build_group_dh(["Аліса", "Боб", "Чарлі"])
MESSAGES: list[dict] = []


def seed_messages():
    if MESSAGES:
        return
    for sender, text in [
        ("Аліса", "Всім привіт! Груповий ключ Діффі-Хеллмана сформовано."),
        ("Боб", "Перевіряю розшифрування AES-256-GCM. Все читається коректно."),
        ("Чарлі", "Підтверджую збіг відбитка ключа. Канал захищений."),
    ]:
        MESSAGES.append(PEERS[sender].encrypt_msg(text))


HTML = """<!doctype html>
<html lang="uk">
<head>
<meta charset="utf-8">
<title>ЛР №4 — Захищений чат (Diffie-Hellman + AES-256-GCM)</title>
<style>
  body { font-family: -apple-system, sans-serif; background: #f4f6f9; color: #1d2430; padding: 24px; margin: 0; }
  .wrap { max-width: 960px; margin: 0 auto; }
  .card { background: #fff; border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,.06); padding: 20px 24px; margin-bottom: 16px; }
  h1 { font-size: 20px; margin: 0 0 6px; }
  .sub { color: #5b6577; font-size: 13px; margin-bottom: 12px; }
  .peers { display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px; margin-top: 10px; }
  .peer { background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 10px 12px; font-size: 12px; }
  .peer strong { font-size: 14px; color: #1e40af; }
  .fp { font-family: Menlo, monospace; color: #065f46; word-break: break-all; margin-top: 4px; }
  .msg { border-left: 4px solid #2563eb; background: #f8fafc; padding: 10px 12px; margin-bottom: 10px; border-radius: 0 8px 8px 0; }
  .msg .meta { font-size: 12px; color: #5b6577; margin-bottom: 4px; }
  .msg .wire { font-family: Menlo, monospace; font-size: 11px; color: #6b7280; margin-top: 4px; word-break: break-all; }
</style>
</head>
<body>
<div class="wrap">
  <div class="card">
    <h1>Захищений чат для 3 учасників (груповий Діффі-Хеллман + AES-256-GCM)</h1>
    <div class="sub">Лабораторна робота №4 • RFC 3526 MODP 2048-біт • SHA-256 KDF • Спільний ключ для всіх учасників</div>
    <div class="peers">
      {% for name, p in peers.items() %}
      <div class="peer">
        <strong>{{ name }}</strong><br>
        Pub (prefix): <span style="font-family:Menlo,monospace">{{ p.pub_prefix }}</span>
        <div class="fp">SHA-256(K): {{ p.fp }}</div>
      </div>
      {% endfor %}
    </div>
  </div>
  <div class="card">
    <h1 style="font-size:16px;margin-bottom:10px">Повідомлення у чаті (розшифрований вигляд і шифротекст у каналі)</h1>
    {% for m in messages %}
    <div class="msg">
      <div class="meta"><strong>{{ m.sender }}</strong> • {{ m.time }}</div>
      <div>{{ m.plain }}</div>
      <div class="wire">wire (AES-GCM): nonce={{ m.nonce }} | ct={{ m.ciphertext }}</div>
    </div>
    {% endfor %}
  </div>
</div>
</body>
</html>"""


@app.get("/")
def index():
    seed_messages()
    peer_info = {
        name: {
            "pub_prefix": hex(p.pub)[:18] + "...",
            "fp": hashlib.sha256(p.aes_key).hexdigest()[:24],
        }
        for name, p in PEERS.items()
    }
    reader = PEERS["Чарлі"]
    view = [
        {
            "sender": m["sender"],
            "time": m["time"],
            "plain": reader.decrypt_msg(m),
            "nonce": m["nonce"],
            "ciphertext": m["ciphertext"][:48] + "...",
        }
        for m in MESSAGES
    ]
    return render_template_string(HTML, peers=peer_info, messages=view)


if __name__ == "__main__":
    seed_messages()
    fps = {n: hashlib.sha256(p.aes_key).hexdigest()[:24] for n, p in PEERS.items()}
    print("Відбитки спільного ключа (3 учасники):", fps)
    assert len(set(fps.values())) == 1
    for m in MESSAGES:
        print(f"[{m['sender']}] wire={m['ciphertext'][:36]}... -> Bob reads: {PEERS['Боб'].decrypt_msg(m)}")
    import sys
    if "--serve" in sys.argv:
        app.run(host="127.0.0.1", port=5054, debug=False)
