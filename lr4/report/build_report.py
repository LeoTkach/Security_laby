#!/usr/bin/env python3
"""Звіт ЛР №4 «Безпека програм та даних» (Diffie-Hellman чат)."""
from pathlib import Path
from zvit import ReviewerInfo, StudentInfo, TitlePageConfig, ZvitBuilder, add_title_page, convert_docx_to_pdf

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
FIG = HERE / "figures"
OUT = HERE / "Security-Ткач Л-лр4.docx"

b = ZvitBuilder()
p = lambda t, **kw: b.add_paragraph(t, **kw)
fig = lambda n, c: b.add_figure(FIG / n, c)
code = lambda path, s, e: b.add_code("\n".join((ROOT / path).read_text(encoding="utf-8").splitlines()[s - 1:e]))

add_title_page(b, TitlePageConfig(
    report_kind="з лабораторної роботи №4",
    discipline="з дисципліни «Безпека програм та даних»",
    student=StudentInfo("ПЗПІ-23-5", "Ткач Л. Я."),
    reviewer=ReviewerInfo("Олійник О. О."),
))
b.start_body()

b.add_heading("1 ЗАХИЩЕНИЙ ЧАТ НА БАЗІ ДІФФІ-ХЕЛЛМАНА ТА AES-256-GCM")
b.add_heading("1.1 Мета роботи", level=2)
p("Реалізувати протокол узгодження спільного ключа Діффі-Хеллмана для трьох і більше учасників та використати отриманий ключ у симетричному шифруванні повідомлень чату.")

b.add_heading("1.2 Реалізація", level=2)
p("Використано стандартну групу RFC 3526 (2048-бітне просте число p і генератор g = 2). Для трьох учасників (Аліса, Боб, Чарлі) побудовано кільцевий груповий протокол Діффі-Хеллмана: після двох раундів обміну проміжними степенями кожен учасник незалежно отримує спільний секрет g^(x1·x2·x3) mod p. З нього через SHA-256 формується 256-бітний ключ AES-GCM для автентифікованого шифрування кожного повідомлення з випадковим 96-бітним nonce.")
code("chat_server.py", 59, 75)

b.add_heading("1.3 Результати", level=2)
p("Усі три учасники отримали однаковий відбиток ключа SHA-256(K). У журналі сервера видно, що по каналу передаються лише nonce і шифротекст AES-GCM, а кожен учасник успішно розшифровує повідомлення інших.")
fig("run.png", "Рисунок 1.1 - Перевірка збігу групового ключа та розшифрування")
fig("ui.png", "Рисунок 1.2 - Вебінтерфейс захищеного чату для трьох учасників")

b.add_heading("1.4 Захист від атаки MITM", level=2)
p("Чистий алгоритм Діффі-Хеллмана не автентифікує публічні ключі, тому вразливий до атаки посередника (Man-in-the-Middle). У реальних системах публічні значення підписуються сертифікатом або довгостроковим ключем RSA/Ed25519.")

b.add_heading("Висновки", level=2)
p("Побудовано груповий чат із трьома учасниками, які узгоджують спільний секрет за протоколом Діффі-Хеллмана (MODP 2048 біт) і шифрують трафік алгоритмом AES-256-GCM.")

b.add_heading("ПЕРЕЛІК ВИКОРИСТАНИХ ДЖЕРЕЛ")
p("1. RFC 3526. More Modular Exponential (MODP) Diffie-Hellman groups. URL: https://datatracker.ietf.org/doc/html/rfc3526.")
p("2. Бабій А. С., Олійник О. О. Методичні вказівки до лабораторної роботи №4 з дисципліни «Безпека програм та даних». Харків : ХНУРЕ, 2026.")

b.save(OUT)
print("Saved:", OUT)
print("Saved:", convert_docx_to_pdf(OUT))
