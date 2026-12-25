#!/usr/bin/env python3
"""ЛР №3: власна хеш-функція (2/4/8 біт), лавинний ефект, колізії (ручна й авто) та RSA-підпис."""

import io
import zipfile
from pathlib import Path
from PIL import Image, PngImagePlugin
from docx import Document
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from flask import Flask, jsonify, render_template_string, request

SAMPLES = Path(__file__).resolve().parent / "samples"
app = Flask(__name__)

# Демо-ключ RSA для додаткового пункту 7 (цифровий підпис дайджесту)
SIGN_PRIV = rsa.generate_private_key(public_exponent=65537, key_size=2048)
SIGN_PUB = SIGN_PRIV.public_key()


def custom_hash(data: bytes, bits: int = 8) -> int:
    """Власна нелінійна хеш-функція з перемішуванням (2, 4 або 8 біт)."""
    if bits not in (2, 4, 8):
        raise ValueError("Підтримується лише довжина 2, 4 або 8 біт")
    h = 0x9E3779B9
    for i, b in enumerate(data):
        h ^= (b + 0x5A + (i * 131)) & 0xFFFFFFFF
        h = ((h << 7) | (h >> 25)) & 0xFFFFFFFF
        h = (h * 0x85EBCA6B) & 0xFFFFFFFF
        h ^= (h >> 13)
    # Фінальне перемішування (avalanche finalizer)
    h ^= (h >> 16)
    h = (h * 0xC2B2AE35) & 0xFFFFFFFF
    h ^= (h >> 15)
    # Складання 32 біт у 8 -> 4 -> 2 біти через XOR половин
    b8 = (h ^ (h >> 8) ^ (h >> 16) ^ (h >> 24)) & 0xFF
    if bits == 8:
        return b8
    b4 = (b8 ^ (b8 >> 4)) & 0x0F
    if bits == 4:
        return b4
    return (b4 ^ (b4 >> 2)) & 0x03


def hash_bin(data: bytes, bits: int = 8) -> str:
    return format(custom_hash(data, bits), f"0{bits}b")


def avalanche_percent(data: bytes, bits: int = 8) -> float:
    """Середній відсоток змінених бітів хешу при зміні 1 байту входу."""
    base = custom_hash(data, bits)
    changed_sum = 0.0
    trials = 0
    step = max(1, len(data) // 64)
    for i in range(0, len(data), step):
        mut = bytearray(data)
        mut[i] ^= 0x01
        diff = bin(base ^ custom_hash(bytes(mut), bits)).count("1")
        changed_sum += (diff / bits) * 100.0
        trials += 1
    return changed_sum / max(trials, 1)


def create_samples():
    SAMPLES.mkdir(parents=True, exist_ok=True)
    # 1. Документ Word (.docx)
    docx_path = SAMPLES / "document.docx"
    doc = Document()
    doc.add_heading("Звіт про тестування цілісності", level=1)
    doc.add_paragraph("Оригінальний документ для лабораторної роботи №3 з безпеки програм та даних.")
    doc.core_properties.author = "Ткач Л. Я."
    doc.core_properties.comments = "orig"
    doc.save(str(docx_path))

    # 2. Файл з вихідним кодом (.py)
    py_path = SAMPLES / "program.py"
    py_path.write_text(
        'def greet(name: str) -> str:\n'
        '    return f"Вітаю, {name}!"\n\n'
        'if __name__ == "__main__":\n'
        '    print(greet("ПЗПІ-23-5"))\n',
        encoding="utf-8",
    )

    # 3. Зображення (.png)
    png_path = SAMPLES / "image.png"
    img = Image.new("RGB", (240, 120), (37, 99, 235))
    for x in range(240):
        for y in range(120):
            if (x // 20 + y // 20) % 2 == 0:
                img.putpixel((x, y), (59, 130, 246))
    meta = PngImagePlugin.PngInfo()
    meta.add_text("Comment", "orig")
    img.save(str(png_path), pnginfo=meta)

    return docx_path, py_path, png_path


def _mutate_docx_metadata(path: Path, nonce: int) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(path, "r") as zin, zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zout:
        for item in zin.infolist():
            raw = zin.read(item.filename)
            if item.filename == "docProps/core.xml":
                s = raw.decode("utf-8")
                marker = f"meta-{nonce}"
                if "<dc:description>" in s:
                    import re
                    s = re.sub(r"<dc:description>.*?</dc:description>", f"<dc:description>{marker}</dc:description>", s)
                else:
                    s = s.replace("</cp:coreProperties>", f"<dc:description>{marker}</dc:description></cp:coreProperties>")
                raw = s.encode("utf-8")
            zout.writestr(item, raw)
    return buf.getvalue()


def _mutate_py_comment(path: Path, nonce: int) -> bytes:
    base = path.read_text(encoding="utf-8").rstrip("\n")
    # Невидимі пробіли у коментарі в кінці або службовий тег
    return (base + "\n# meta:" + str(nonce) + "\n").encode("utf-8")


def _mutate_png_metadata(path: Path, nonce: int) -> bytes:
    img = Image.open(path)
    meta = PngImagePlugin.PngInfo()
    meta.add_text("Comment", f"meta-{nonce}")
    buf = io.BytesIO()
    img.save(buf, format="PNG", pnginfo=meta)
    return buf.getvalue()


def find_auto_collision(path: Path, bits: int = 8) -> dict:
    orig_bytes = path.read_bytes()
    target = custom_hash(orig_bytes, bits)
    ext = path.suffix.lower()
    mutator = {
        ".docx": _mutate_docx_metadata,
        ".py": _mutate_py_comment,
        ".png": _mutate_png_metadata,
    }[ext]
    for nonce in range(1, 50000):
        cand = mutator(path, nonce)
        if cand != orig_bytes and custom_hash(cand, bits) == target:
            out_path = path.with_name(f"{path.stem}_collision_{bits}bit{ext}")
            out_path.write_bytes(cand)
            return {
                "file": path.name,
                "collision_file": out_path.name,
                "bits": bits,
                "hash_bin": format(target, f"0{bits}b"),
                "attempts": nonce,
                "orig_size": len(orig_bytes),
                "new_size": len(cand),
            }
    raise RuntimeError("Колізію не знайдено")


def find_manual_collision_text(orig: Path, bits: int = 2) -> dict:
    target = custom_hash(orig.read_bytes(), bits)
    # Ручний підбір зміни вмісту для 2-бітного хешу (очікувано ~4 спроби)
    candidates = [
        'def greet(name: str) -> str:\n    return f"Привіт, {name}!"\n\nif __name__ == "__main__":\n    print(greet("ПЗПІ-23-5"))\n',
        'def greet(name: str) -> str:\n    return f"Добрий день, {name}!"\n\nif __name__ == "__main__":\n    print(greet("ПЗПІ-23-5"))\n',
        'def greet(name: str) -> str:\n    return f"Хай, {name}!"\n\nif __name__ == "__main__":\n    print(greet("ПЗПІ-23-5"))\n',
        'def greet(name: str) -> str:\n    return f"Здоров, {name}!"\n\nif __name__ == "__main__":\n    print(greet("ПЗПІ-23-5"))\n',
        'def greet(name: str) -> str:\n    return f"Вітаємо, {name}!"\n\nif __name__ == "__main__":\n    print(greet("ПЗПІ-23-5"))\n',
        'def greet(name: str) -> str:\n    return f"Салют, {name}!"\n\nif __name__ == "__main__":\n    print(greet("ПЗПІ-23-5"))\n',
    ]
    for idx, text in enumerate(candidates, 1):
        b = text.encode("utf-8")
        if custom_hash(b, bits) == target:
            out_path = SAMPLES / "program_manual_collision_2bit.py"
            out_path.write_bytes(b)
            return {"file": out_path.name, "hash_bin": format(target, f"0{bits}b"), "picked_candidate": idx, "changed_line": text.splitlines()[1].strip()}
    return {"file": None}


def sign_digest(data: bytes) -> tuple[str, bool]:
    sig = SIGN_PRIV.sign(
        data,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256(),
    )
    SIGN_PUB.verify(
        sig, data,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256(),
    )
    return sig.hex()[:48] + "...", True


HTML = """<!doctype html>
<html lang="uk">
<head>
<meta charset="utf-8">
<title>ЛР №3 — Власна хеш-функція та колізії</title>
<style>
  body { font-family: -apple-system, sans-serif; background: #f4f6f9; color: #1d2430; padding: 24px; margin: 0; }
  .wrap { max-width: 980px; margin: 0 auto; }
  .card { background: #fff; border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,.06); padding: 20px 24px; margin-bottom: 16px; }
  h1 { font-size: 20px; margin: 0 0 6px; }
  .sub { color: #5b6577; font-size: 13px; margin-bottom: 14px; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; font-family: Menlo, monospace; }
  th, td { border-bottom: 1px solid #e5e9f0; padding: 7px 9px; text-align: left; }
  th { background: #f8fafc; font-family: -apple-system, sans-serif; }
  .badge { background: #ecfdf5; color: #065f46; padding: 2px 8px; border-radius: 10px; font-size: 12px; font-weight: 600; }
</style>
</head>
<body>
<div class="wrap">
  <div class="card">
    <h1>Перевірка цілісності, лавинного ефекту та колізій власної хеш-функції</h1>
    <div class="sub">Лабораторна робота №3 • 2 / 4 / 8 біт • Автоматичні колізії через метадані • RSA-PSS підпис</div>
    <table>
      <thead><tr><th>Файл</th><th>2 біт</th><th>4 біт</th><th>8 біт</th><th>Лавинний ефект (8 біт)</th><th>RSA-підпис</th></tr></thead>
      <tbody>
      {% for r in rows %}
      <tr><td>{{ r.name }}</td><td>{{ r.h2 }}</td><td>{{ r.h4 }}</td><td>{{ r.h8 }}</td><td><span class="badge">{{ '%.1f'|format(r.av) }}%</span></td><td>{{ r.sig }}</td></tr>
      {% endfor %}
      </tbody>
    </table>
  </div>
  <div class="card">
    <h1 style="font-size:16px">Автоматично знайдені колізії (8 біт, без видимої зміни вмісту)</h1>
    <table>
      <thead><tr><th>Оригінал</th><th>Файл-колізія</th><th>Хеш (8 біт)</th><th>Спроб</th><th>Розмір до/після</th></tr></thead>
      <tbody>
      {% for c in cols %}
      <tr><td>{{ c.file }}</td><td>{{ c.collision_file }}</td><td>{{ c.hash_bin }}</td><td>{{ c.attempts }}</td><td>{{ c.orig_size }} / {{ c.new_size }} Б</td></tr>
      {% endfor %}
      </tbody>
    </table>
  </div>
</div>
</body>
</html>"""


@app.get("/")
def index():
    paths = create_samples()
    rows = []
    cols = []
    for pth in paths:
        data = pth.read_bytes()
        sig, _ = sign_digest(data)
        rows.append({
            "name": pth.name,
            "h2": hash_bin(data, 2),
            "h4": hash_bin(data, 4),
            "h8": hash_bin(data, 8),
            "av": avalanche_percent(data, 8),
            "sig": sig[:24] + "...",
        })
        cols.append(find_auto_collision(pth, 8))
    return render_template_string(HTML, rows=rows, cols=cols)


def run_cli():
    docx_p, py_p, png_p = create_samples()
    print("=== Дайджести та лавинний ефект ===")
    for pth in (docx_p, py_p, png_p):
        data = pth.read_bytes()
        av2 = avalanche_percent(data, 2)
        av4 = avalanche_percent(data, 4)
        av8 = avalanche_percent(data, 8)
        sig, ok = sign_digest(data)
        print(f"{pth.name:14s} | 2b={hash_bin(data,2)} ({av2:.1f}%) | 4b={hash_bin(data,4)} ({av4:.1f}%) | 8b={hash_bin(data,8)} ({av8:.1f}%) | RSA={ok}")
    print("\n=== Ручна колізія (2 біт) ===")
    print(find_manual_collision_text(py_p, 2))
    print("\n=== Автоматичні колізії (8 біт) ===")
    for pth in (docx_p, py_p, png_p):
        print(find_auto_collision(pth, 8))


if __name__ == "__main__":
    import sys
    if "--serve" in sys.argv:
        app.run(host="127.0.0.1", port=5053, debug=False)
    else:
        run_cli()
