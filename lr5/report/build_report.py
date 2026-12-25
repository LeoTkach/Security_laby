#!/usr/bin/env python3
"""Звіт ЛР №5 «Безпека програм та даних» (LiqPay + OAuth2)."""
from pathlib import Path
from zvit import ReviewerInfo, StudentInfo, TitlePageConfig, ZvitBuilder, add_title_page, convert_docx_to_pdf

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
FIG = HERE / "figures"
OUT = HERE / "Security-Ткач Л-лр5.docx"

b = ZvitBuilder()
p = lambda t, **kw: b.add_paragraph(t, **kw)
fig = lambda n, c: b.add_figure(FIG / n, c)
code = lambda path, s, e: b.add_code("\n".join((ROOT / path).read_text(encoding="utf-8").splitlines()[s - 1:e]))

add_title_page(b, TitlePageConfig(
    report_kind="з лабораторної роботи №5",
    discipline="з дисципліни «Безпека програм та даних»",
    student=StudentInfo("ПЗПІ-23-5", "Ткач Л. Я."),
    reviewer=ReviewerInfo("Олійник О. О."),
))
b.start_body()

b.add_heading("1 ПЛАТІЖНА ФОРМА ВЕБСАЙТУ ТА ПЕРЕВІРКА ПІДПИСУ")
b.add_heading("1.1 Мета роботи", level=2)
p("Освоїти механізм підписання платіжних запитів і серверних сповіщень (callback) інтернет-магазину на прикладі схеми LiqPay, обробити успішну та неуспішну оплату з оновленням залишків товару та додати автентифікацію OAuth2.")

b.add_heading("1.2 Реалізація", level=2)
p("У lr5/shop_app.py створено тестовий інтернет-магазин у режимі sandbox (товари «ЗАЗ-968» — 3 шт. на старті та «ЛуАЗ-969М» — 2 шт.). Підпис запиту та callback-сповіщення обчислюється за формулою методички Base64(SHA-1(...)) із приватним ключем і перевіряється функцією hmac.compare_digest (захист від атак за часом). Прапорець processed унеможливлює повторне списання товару при дубльованому callback. Також реалізовано OAuth2-потік зі state-перевіркою проти CSRF.")
code("shop_app.py", 24, 41)

b.add_heading("1.3 Результати тестування", level=2)
p("Після успішного тестового платежу (sim_status=success) підпис визнано дійсним і залишок ЗАЗ-968 зменшився з 3 до 2 шт. Після відхиленого платежу (sim_status=failure) залишок залишився 2 шт. Підроблене сповіщення з модифікованим підписом відхилено кодом HTTP 400.")
fig("tests.png", "Рисунок 1.1 - Перевірка успішного, неуспішного й підробленого callback")
fig("ui.png", "Рисунок 1.2 - Інтерфейс магазину та журнал перевірки підписів")

b.add_heading("Висновки", level=2)
p("Реалізовано безпечний цикл оплати в sandbox-режимі з криптографічною перевіркою підпису, захистом від повторного оброблення замовлень і OAuth2-авторизацією покупця.")

b.add_heading("ПЕРЕЛІК ВИКОРИСТАНИХ ДЖЕРЕЛ")
p("1. LiqPay API Documentation. URL: https://www.liqpay.ua/documentation/api/ (дата звернення: 25.12.2026).")
p("2. Бабій А. С., Олійник О. О. Методичні вказівки до лабораторної роботи №5 з дисципліни «Безпека програм та даних». Харків : ХНУРЕ, 2026.")

b.save(OUT)
print("Saved:", OUT)
print("Saved:", convert_docx_to_pdf(OUT))
