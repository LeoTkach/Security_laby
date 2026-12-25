#!/usr/bin/env python3
"""Звіт ЛР №3 «Безпека програм та даних» (Хеш-функції)."""
from pathlib import Path
from zvit import ReviewerInfo, StudentInfo, TitlePageConfig, ZvitBuilder, add_title_page, convert_docx_to_pdf

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
FIG = HERE / "figures"
OUT = HERE / "Security-Ткач Л-лр3.docx"

b = ZvitBuilder()
p = lambda t, **kw: b.add_paragraph(t, **kw)
fig = lambda n, c: b.add_figure(FIG / n, c)
code = lambda path, s, e: b.add_code("\n".join((ROOT / path).read_text(encoding="utf-8").splitlines()[s - 1:e]))

add_title_page(b, TitlePageConfig(
    report_kind="з лабораторної роботи №3",
    discipline="з дисципліни «Безпека програм та даних»",
    student=StudentInfo("ПЗПІ-23-5", "Ткач Л. Я."),
    reviewer=ReviewerInfo("Олійник О. О."),
))
b.start_body()

b.add_heading("1 ВЛАСНА ХЕШ-ФУНКЦІЯ ТА ГЕНЕРАЦІЯ КОЛІЗІЙ")
b.add_heading("1.1 Мета роботи", level=2)
p("Розробити власну хеш-функцію з вибором довжини 2, 4 або 8 біт і лавинним ефектом понад 30%, обчислити дайджести для документа, вихідного коду й зображення, підібрати ручну та автоматичну колізії без видимої зміни вмісту та реалізувати RSA-підпис.")

b.add_heading("1.2 Опис реалізації", level=2)
p("У lr3/hash_lab.py реалізовано функцію custom_hash на основі циклічного зсуву, множення на непарні константи та фінального згортання 32-бітного стану XOR-ом половин до 8, 4 або 2 біт. Для автоматичної колізії змінюються лише невидимі поля: docProps/core.xml у .docx, коментар у кінці .py та PNG-чанк Comment у зображенні. Додатково виконано підпис дайджесту алгоритмом RSA-PSS-SHA256.")
code("hash_lab.py", 21, 41)

b.add_heading("1.3 Результати експериментів", level=2)
p("Лавинний ефект на всіх трьох типах файлів перевищив необхідний поріг 30% і наблизився до теоретичного максимуму 50%. Ручну колізію на 2 бітах підібрано зміною вітання у program.py, а автоматичний генератор знайшов 8-бітні колізії для document.docx, program.py та image.png.")
fig("run.png", "Рисунок 1.1 - Обчислення дайджестів, лавинного ефекту та колізій")
fig("avalanche.png", "Рисунок 1.2 - Порівняння лавинного ефекту з порогом 30%")
fig("ui.png", "Рисунок 1.3 - Вебінтерфейс перевірки цілісності та колізій")

b.add_heading("Висновки", level=2)
p("Розроблена хеш-функція демонструє потрібне перемішування для файлів .docx, .py і .png, але мала розрядність (2–8 біт) робить її вразливою до швидкого підбору колізій через метадані. Для реального контролю цілісності потрібні стійкі алгоритми рівня SHA-256 та цифровий підпис RSA-PSS.")

b.add_heading("ПЕРЕЛІК ВИКОРИСТАНИХ ДЖЕРЕЛ")
p("1. FIPS PUB 180-4. Secure Hash Standard (SHS). NIST, 2015.")
p("2. Бабій А. С., Олійник О. О. Методичні вказівки до лабораторної роботи №3 з дисципліни «Безпека програм та даних». Харків : ХНУРЕ, 2026.")

b.save(OUT)
print("Saved:", OUT)
print("Saved:", convert_docx_to_pdf(OUT))
