#!/usr/bin/env python3
"""Звіт ЛР №2 «Безпека програм та даних» (RSA клієнт-сервер)."""
from pathlib import Path
from zvit import ReviewerInfo, StudentInfo, TitlePageConfig, ZvitBuilder, add_title_page, convert_docx_to_pdf

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
FIG = HERE / "figures"
OUT = HERE / "Security-Ткач Л-лр2.docx"

b = ZvitBuilder()
p = lambda t, **kw: b.add_paragraph(t, **kw)
fig = lambda n, c: b.add_figure(FIG / n, c)
code = lambda path, s, e: b.add_code("\n".join((ROOT / path).read_text(encoding="utf-8").splitlines()[s - 1:e]))

add_title_page(b, TitlePageConfig(
    report_kind="з лабораторної роботи №2",
    discipline="з дисципліни «Безпека програм та даних»",
    student=StudentInfo("ПЗПІ-23-5", "Ткач Л. Я."),
    reviewer=ReviewerInfo("Олійник О. О."),
))
b.start_body()

b.add_heading("1 КЛІЄНТ-СЕРВЕРНИЙ RSA-2048 ОБМІН")
b.add_heading("1.1 Мета роботи", level=2)
p("Розробити клієнт-серверну систему двостороннього асиметричного шифрування RSA на двох різних мовах програмування та двох різних криптографічних бібліотеках із довжиною ключів понад 1024 біти.")

b.add_heading("1.2 Архітектура та стандартизація", level=2)
p("Серверна частина (lr2/server.py) написана на Python з бібліотекою cryptography, а клієнт (lr2/client.mjs) — на Node.js із вбудованим модулем crypto (OpenSSL). Додатково реалізовано вебінтерфейс на браузерному WebCrypto API. Щоб різні реалізації RSA коректно читали ключі й шифротексти одне одного, скрізь зафіксовано формат ключів X.509 SPKI PEM, розмір 2048 біт і схему доповнення OAEP з хеш-функцією SHA-256 та MGF1-SHA256.")
code("server.py", 123, 159)
code("client.mjs", 8, 45)

b.add_heading("1.3 Результати тестування", level=2)
p("При вході з коректним логіном і паролем клієнт Node.js шифрує JSON-об'єкт відкритим ключем Python-сервера, сервер розшифровує його, перевіряє облікові дані та повертає токен сесії, зашифрований уже відкритим ключем клієнта. Для хибного пароля сервер так само повертає зашифровану відповідь DENIED.")
fig("exchange.png", "Рисунок 1.1 - Двосторонній обмін RSA-2048 між Node.js і Python")
fig("ui.png", "Рисунок 1.2 - Вебінтерфейс клієнт-серверної автентифікації RSA-2048")

b.add_heading("Висновки", level=2)
p("Показано практичну сумісність двох різних стеків (Python/cryptography та Node.js/OpenSSL і WebCrypto) при використанні стандартних форматів SPKI PEM і RSA-OAEP-SHA256 із ключами 2048 біт. Дані та відповідь сервера захищено в обох напрямках.")

b.add_heading("ПЕРЕЛІК ВИКОРИСТАНИХ ДЖЕРЕЛ")
p("1. RFC 8017. PKCS #1: RSA Cryptography Specifications Version 2.2. URL: https://datatracker.ietf.org/doc/html/rfc8017.")
p("2. Python cryptography docs. URL: https://cryptography.io/en/latest/ (дата звернення: 25.12.2026).")
p("3. Бабій А. С., Олійник О. О. Методичні вказівки до лабораторної роботи №2 з дисципліни «Безпека програм та даних». Харків : ХНУРЕ, 2026.")

b.save(OUT)
print("Saved:", OUT)
print("Saved:", convert_docx_to_pdf(OUT))
