#!/usr/bin/env python3
"""Вебінтерфейс для перевірки DES (ЛР №1)."""

from flask import Flask, jsonify, render_template_string, request
from des_core import check_weak_key, decrypt, encrypt

app = Flask(__name__)

HTML = """<!doctype html>
<html lang="uk">
<head>
<meta charset="utf-8">
<title>ЛР №1 — DES (власна реалізація)</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: #f4f6f9; color: #1d2430; margin: 0; padding: 24px; }
  .wrap { max-width: 960px; margin: 0 auto; }
  .card { background: #fff; border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,.06); padding: 20px 24px; margin-bottom: 18px; }
  h1 { font-size: 20px; margin: 0 0 6px; }
  .sub { color: #5b6577; font-size: 13px; margin-bottom: 14px; }
  label { font-size: 13px; font-weight: 600; display: block; margin: 10px 0 4px; }
  input, textarea { width: 100%; box-sizing: border-box; font-family: Menlo, monospace; font-size: 13px; padding: 8px 10px; border: 1px solid #cfd6e1; border-radius: 6px; }
  textarea { min-height: 70px; resize: vertical; }
  .btns { margin-top: 12px; display: flex; gap: 10px; }
  button { background: #2563eb; color: #fff; border: 0; padding: 9px 16px; border-radius: 6px; cursor: pointer; font-weight: 600; }
  button.sec { background: #0f766e; }
  button.warn { background: #b45309; }
  .msg { margin-top: 12px; padding: 10px 12px; border-radius: 6px; font-size: 13px; }
  .ok { background: #ecfdf5; color: #065f46; border: 1px solid #a7f3d0; }
  .err { background: #fef2f2; color: #991b1b; border: 1px solid #fecaca; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; margin-top: 10px; font-family: Menlo, monospace; }
  th, td { border-bottom: 1px solid #e5e9f0; padding: 5px 8px; text-align: left; }
  th { background: #f8fafc; font-family: -apple-system, sans-serif; }
  .bar { background: #e5e9f0; height: 8px; border-radius: 4px; overflow: hidden; width: 140px; display: inline-block; }
  .fill { background: #2563eb; height: 100%; }
</style>
</head>
<body>
<div class="wrap">
  <div class="card">
    <h1>DES — шифрування, перевірка слабких ключів та ентропія раундів</h1>
    <div class="sub">Лабораторна робота №1 • Власна реалізація мережі Фейстеля (16 раундів, 64-біт блок, 56-біт ключ) без криптобібліотек</div>
    <label for="key">Ключ (8 символів ASCII або 16 hex-цифр):</label>
    <input id="key" value="{{ key }}">
    <label for="text">Відкритий текст (UTF-8) / Шифротекст (hex):</label>
    <textarea id="text">{{ text }}</textarea>
    <div class="btns">
      <button onclick="run('encrypt')">Зашифрувати</button>
      <button class="sec" onclick="run('decrypt')">Розшифрувати</button>
      <button class="warn" onclick="testWeak()">Перевірити слабкий ключ</button>
    </div>
    <div id="status"></div>
    <label for="out">Результат:</label>
    <textarea id="out" readonly>{{ out }}</textarea>
  </div>
  <div class="card" id="roundsCard" style="display: {{ 'block' if rounds else 'none' }}">
    <h1 style="font-size:16px">Ентропія появи біта 1 по раундах мережі Фейстеля (перший блок)</h1>
    <table>
      <thead><tr><th>Раунд</th><th>Одиниць / 64</th><th>p(1)</th><th>H(p), біт</th><th>Візуалізація</th><th>Стан блоку (hex)</th></tr></thead>
      <tbody id="roundsBody">
        {% for r in rounds %}
        <tr><td>{{ r.round }}</td><td>{{ r.ones }}/64</td><td>{{ '%.4f'|format(r.p1) }}</td><td>{{ '%.4f'|format(r.entropy) }}</td><td><div class="bar"><div class="fill" style="width:{{ (r.entropy*100)|int }}%"></div></div></td><td>{{ r.hex }}</td></tr>
        {% endfor %}
      </tbody>
    </table>
  </div>
</div>
<script>
async function run(mode) {
  const res = await fetch('/api/' + mode, {
    method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({key: document.getElementById('key').value, text: document.getElementById('text').value})
  });
  const data = await res.json();
  const st = document.getElementById('status');
  if (!res.ok) {
    st.innerHTML = '<div class="msg err">' + data.error + '</div>';
    return;
  }
  st.innerHTML = '<div class="msg ok">' + data.message + '</div>';
  document.getElementById('out').value = data.result;
  if (data.rounds && data.rounds.length) {
    document.getElementById('roundsCard').style.display = 'block';
    document.getElementById('roundsBody').innerHTML = data.rounds.map(r =>
      `<tr><td>${r.round}</td><td>${r.ones}/64</td><td>${r.p1.toFixed(4)}</td><td>${r.entropy.toFixed(4)}</td><td><div class="bar"><div class="fill" style="width:${Math.round(r.entropy*100)}%"></div></div></td><td>${r.hex}</td></tr>`
    ).join('');
  }
}
function testWeak() {
  document.getElementById('key').value = '0101010101010101';
  run('encrypt');
}
</script>
</body>
</html>"""


def parse_key(raw: str) -> bytes:
    raw = raw.strip()
    if len(raw) == 16 and all(c in "0123456789abcdefABCDEF" for c in raw):
        return bytes.fromhex(raw)
    kb = raw.encode("utf-8")
    if len(kb) != 8:
        raise ValueError("Ключ має бути 8 байт (8 ASCII-символів) або 16 hex-символів")
    return kb


@app.get("/")
def index():
    demo_key = "133457799BBCDFF1"
    demo_text = "Безпека програм та даних — ХНУРЕ, ПЗПІ-23-5"
    ct, rounds = encrypt(demo_text.encode("utf-8"), bytes.fromhex(demo_key))
    return render_template_string(HTML, key=demo_key, text=demo_text, out=ct.hex(), rounds=rounds)


@app.post("/api/encrypt")
def api_encrypt():
    body = request.get_json(force=True)
    try:
        key = parse_key(body["key"])
        ct, rounds = encrypt(body["text"].encode("utf-8"), key)
        return jsonify({"result": ct.hex(), "rounds": rounds, "message": f"Зашифровано {len(ct)} байт ({len(ct)//8} блоків DES)"})
    except Exception as e:
        return jsonify({"error": str(e)}), 400


@app.post("/api/decrypt")
def api_decrypt():
    body = request.get_json(force=True)
    try:
        key = parse_key(body["key"])
        pt, rounds = decrypt(bytes.fromhex(body["text"].strip()), key)
        return jsonify({"result": pt.decode("utf-8"), "rounds": rounds, "message": "Успішно розшифровано"})
    except Exception as e:
        return jsonify({"error": str(e)}), 400


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5051, debug=False)
