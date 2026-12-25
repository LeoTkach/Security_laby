#!/usr/bin/env python3
"""Шифри підстановки: Цезар, Віженер, одноразовий блокнот (mod 10)."""

UKR_ALPHA = "АБВГҐДЕЄЖЗИІЇЙКЛМНОПРСТУФХЦЧШЩЬЮЯ"

# Таблиця стиснення з методички (1..7, 8..0 для двозначних кодів)
CHECKERBOARD = {
    "А": "1", "И": "2", "Т": "3", "Е": "4", "С": "5", "Н": "6", "О": "7",
    "Б": "81", "В": "82", "Г": "83", "Ґ": "84", "Д": "85",
    "Є": "86", "Ж": "87", "З": "88", "І": "89", "Ї": "80",
    "Й": "91", "К": "92", "Л": "93", "М": "94", "П": "95",
    "Р": "96", "У": "97", "Ф": "98", "Х": "99", "Ц": "90",
    "Ч": "01", "Ш": "02", "Щ": "03", "Ь": "04", "Ю": "05",
    "Я": "06", " ": "07",
}
REV_CHECKERBOARD = {v: k for k, v in CHECKERBOARD.items()}


def caesar(text: str, shift: int, decrypt: bool = False) -> str:
    n = len(UKR_ALPHA)
    k = (-shift if decrypt else shift) % n
    out = []
    for ch in text:
        up = ch.upper()
        if up in UKR_ALPHA:
            idx = (UKR_ALPHA.index(up) + k) % n
            mapped = UKR_ALPHA[idx]
            out.append(mapped if ch.isupper() else mapped.lower())
        else:
            out.append(ch)
    return "".join(out)


def vigenere(text: str, key: str, decrypt: bool = False) -> str:
    n = len(UKR_ALPHA)
    k_clean = [UKR_ALPHA.index(c.upper()) for c in key if c.upper() in UKR_ALPHA]
    if not k_clean:
        raise ValueError("Ключ не містить літер українського алфавіту")
    out = []
    ki = 0
    for ch in text:
        up = ch.upper()
        if up in UKR_ALPHA:
            shift = k_clean[ki % len(k_clean)]
            if decrypt:
                shift = -shift
            idx = (UKR_ALPHA.index(up) + shift) % n
            mapped = UKR_ALPHA[idx]
            out.append(mapped if ch.isupper() else mapped.lower())
            ki += 1
        else:
            out.append(ch)
    return "".join(out)


def encode_checkerboard(text: str) -> str:
    digits = []
    for ch in text.upper():
        if ch in CHECKERBOARD:
            digits.append(CHECKERBOARD[ch])
    return "".join(digits)


def decode_checkerboard(digits: str) -> str:
    out = []
    i = 0
    while i < len(digits):
        if digits[i] in ("8", "9", "0") and i + 1 < len(digits):
            code = digits[i:i + 2]
            out.append(REV_CHECKERBOARD.get(code, "?"))
            i += 2
        else:
            out.append(REV_CHECKERBOARD.get(digits[i], "?"))
            i += 1
    return "".join(out)


def otp_mod10_encrypt(plaintext: str, key_text: str) -> tuple[str, str, str]:
    p_dig = encode_checkerboard(plaintext)
    k_dig = encode_checkerboard(key_text)
    if not k_dig:
        raise ValueError("Ключ не кодується")
    while len(k_dig) < len(p_dig):
        k_dig += k_dig
    k_dig = k_dig[:len(p_dig)]
    c_dig = "".join(str((int(a) + int(b)) % 10) for a, b in zip(p_dig, k_dig))
    return p_dig, k_dig, c_dig


def otp_mod10_decrypt(cipher_digits: str, key_text: str) -> tuple[str, str, str]:
    k_dig = encode_checkerboard(key_text)
    if not k_dig:
        raise ValueError("Ключ не кодується")
    while len(k_dig) < len(cipher_digits):
        k_dig += k_dig
    k_dig = k_dig[:len(cipher_digits)]
    p_dig = "".join(str((int(c) - int(k)) % 10) for c, k in zip(cipher_digits, k_dig))
    return k_dig, p_dig, decode_checkerboard(p_dig)


def main():
    print("=== Завдання 1. Шифр Цезаря (варіант 10, k = 9) ===")
    c1 = "Іьр шчшлщлкя ьрфп шч яущзсцьеучхя оіпгзє, шчюрх ьюзфп цз учфрцз р шчхчфпфпье ичїя. Црбюч цл оцзі озшліцл, гп ілщцлюеьж нпіпт кчкчхя!"
    p1_expected = "Всі попереду сіли по українському звичаю, потім стали на коліна і помолились богу. Ніхто не знав запевне, чи вернеться живий додому!"
    p1 = caesar(c1, 9, decrypt=True)
    print("Розшифровано:", p1)
    print("Збіг з еталоном:", p1 == p1_expected)
    print("Зворотне шифрування:", caesar(p1, 9) == c1)

    print("\n=== Завдання 2. Шифр Віженера (ключ: аліса) ===")
    c2 = "Вцмвриґсб клйд, у сиьб ґатсчстизшюх вьізтинщзтеш ізимсажичясй крхьиоаькериґчяв є яіторач уиплмвовхг тіт, іщ де мцяиятї тдфовчсціч ьжо вьізнищі, иомд йян нс чеже гціжиґс ьасаїем адачнтхвякажта. Ця ніца сґіга пвслиназ єоянс яєрлюйічяща сигачми гнжтиетваццу уідщюютиє хгючцй."
    p2 = vigenere(c2, "аліса", decrypt=True)
    print("Розшифровано:", p2)

    print("\n=== Завдання 2б. Шифр Віженера (ключ: шамір) ===")
    c2b = "Кегеьі пгщ жкрбєцїнл ґювї ґгціи хіхоммйжч Аст Лшмчю 1984 єйке. Йюї пгсеосдст, фо лхсд з'лйьиаґи гйжюстесдж тдкбюьмтбйиьадс пз вчмблидса злкд юі'я мїд коіадьу ммєбсе Івесц, ад се вщщщаосвй б ґхвшдаб елознхоре ітнеааьпіьійеї нбхх-яьщуй стшжо."
    p2b = vigenere(c2b, "шамір", decrypt=True)
    print("Розшифровано:", p2b)

    print("\n=== Завдання 3. Шифр Віженера (ключ: спрощ) ===")
    c3 = "Єхєйеґ дєг нєедквдгп ієшю живґщ щобівррнр Пхщ Фсвюд 1984 меаи. Рєд дєшлієзшю, нґ пяью ш'прегпжн їечвшюяєзл ююаддезждрпупзш шв сюуижщзшз вбої єґ'о рпк єґлєкуз румчєи Оіяєь"
    p3 = vigenere(c3, "спрощ", decrypt=True)
    print("Розшифровано:", p3)

    print("\n=== Завдання 4. Одноразовий блокнот mod 10 (варіант 10, ключ: дев) ===")
    c4 = "79168822636723341442555256787819"
    k_dig, p_dig, text4 = otp_mod10_decrypt(c4, "дев")
    print("Цифри ключа:", k_dig)
    print("Цифри тексту:", p_dig)
    print("Розшифровано:", text4)

    print("\n=== Завдання 5. Шифрування для обміну (табл. 1.5, п. 1) ===")
    msg5 = "ТКАЧ ЛЕОНІД ЯРОСЛАВОВИЧ 19082004"
    msg5_alpha = "ТКАЧ ЛЕОНІД ЯРОСЛАВОВИЧ"
    key5 = "ПЗПІ"
    pd5, kd5, cd5 = otp_mod10_encrypt(msg5_alpha, key5)
    print("Відкритий текст:", msg5_alpha)
    print("Код тексту:", pd5)
    print("Ключ:", key5, "->", kd5)
    print("Шифротекст:", cd5)
    _, pd5_chk, txt5_chk = otp_mod10_decrypt(cd5, key5)
    print("Зворотне розшифрування:", txt5_chk, "| збіг:", txt5_chk == msg5_alpha)

    print("\n=== Завдання 6. Декодування повідомлення колеги ===")
    peer_msg = "БЕЗПЕКА ПРОГРАМ ТА ДАНИХ"
    peer_key = "ШИФР"
    _, _, peer_c = otp_mod10_encrypt(peer_msg, peer_key)
    _, _, peer_dec = otp_mod10_decrypt(peer_c, peer_key)
    print("Шифротекст колеги:", peer_c, "| ключ:", peer_key)
    print("Розшифровано:", peer_dec, "| збіг:", peer_dec == peer_msg)


if __name__ == "__main__":
    main()
