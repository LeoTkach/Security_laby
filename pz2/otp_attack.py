#!/usr/bin/env python3
"""ПЗ №2: програмна реалізація XOR OTP та атака на шифр Цезаря."""

import math
import secrets
from collections import Counter

UKR_ALPHA = "АБВГҐДЕЄЖЗИІЇЙКЛМНОПРСТУФХЦЧШЩЬЮЯ"

# Орієнтовні частоти літер української мови (%)
UKR_FREQ = {
    "О": 9.28, "А": 8.34, "Н": 7.10, "І": 6.23, "И": 6.00, "В": 5.50,
    "Р": 5.48, "Т": 4.77, "Е": 4.59, "С": 4.57, "К": 3.54, "Л": 3.93,
    "У": 3.38, "Д": 3.06, "М": 3.02, "П": 2.84, "Я": 2.16, "З": 2.10,
    "Ь": 1.83, "Г": 1.59, "Б": 1.53, "Й": 1.24, "Х": 1.17, "Ч": 1.15,
    "Ж": 0.94, "Ц": 0.85, "Ш": 0.71, "Є": 0.69, "Ю": 0.61, "Ї": 0.56,
    "Щ": 0.32, "Ф": 0.27, "Ґ": 0.01,
}


def xor_otp_encrypt(plaintext: str, key: bytes | None = None) -> tuple[bytes, bytes]:
    data = plaintext.encode("utf-8")
    if key is None:
        key = secrets.token_bytes(len(data))
    if len(key) < len(data):
        raise ValueError("Ключ OTP має бути не коротшим за повідомлення")
    key_used = key[:len(data)]
    cipher = bytes(a ^ b for a, b in zip(data, key_used))
    return cipher, key_used


def xor_otp_decrypt(cipher: bytes, key: bytes) -> str:
    if len(key) < len(cipher):
        raise ValueError("Ключ занадто короткий")
    plain = bytes(a ^ b for a, b in zip(cipher, key[:len(cipher)]))
    return plain.decode("utf-8")


def caesar(text: str, shift: int, decrypt: bool = False) -> str:
    n = len(UKR_ALPHA)
    k = (-shift if decrypt else shift) % n
    out = []
    for ch in text:
        up = ch.upper()
        if up in UKR_ALPHA:
            m = UKR_ALPHA[(UKR_ALPHA.index(up) + k) % n]
            out.append(m if ch.isupper() else m.lower())
        else:
            out.append(ch)
    return "".join(out)


def chi_squared_score(text: str) -> float:
    letters = [ch.upper() for ch in text if ch.upper() in UKR_ALPHA]
    total = len(letters)
    if total == 0:
        return float("inf")
    counts = Counter(letters)
    score = 0.0
    for ch in UKR_ALPHA:
        observed = counts.get(ch, 0)
        expected = total * UKR_FREQ[ch] / 100.0
        score += ((observed - expected) ** 2) / max(expected, 0.01)
    return score


def attack_caesar(ciphertext: str) -> list[tuple[int, float, str]]:
    candidates = []
    for shift in range(len(UKR_ALPHA)):
        dec = caesar(ciphertext, shift, decrypt=True)
        score = chi_squared_score(dec)
        candidates.append((shift, score, dec))
    candidates.sort(key=lambda x: x[1])
    return candidates


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def main():
    print("=== 1. Одноразовий блокнот на базі XOR та UTF-8 ===")
    msg = "Конфіденційне повідомлення для ПЗ №2 з безпеки програм та даних."
    cipher, key = xor_otp_encrypt(msg)
    restored = xor_otp_decrypt(cipher, key)
    print(f"Довжина повідомлення: {len(msg.encode('utf-8'))} байт")
    print(f"Ключ (hex, перші 24 б): {key[:24].hex()}")
    print(f"Шифротекст (hex, перші 24 б): {cipher[:24].hex()}")
    print(f"Ентропія відкритого тексту: {shannon_entropy(msg.encode('utf-8')):.3f} біт/байт")
    print(f"Ентропія шифротексту:      {shannon_entropy(cipher):.3f} біт/байт")
    print(f"Збіг після розшифрування:   {restored == msg}")

    print("\n=== 2. Атака на шифр Цезаря (повний перебір + хі-квадрат) ===")
    sample = (
        "Криптографія забезпечує конфіденційність, цілісність та автентичність інформації "
        "під час передавання відкритими каналами зв'язку між користувачами інформаційної системи."
    )
    true_shift = 13
    enc = caesar(sample, true_shift)
    print(f"Справжній ключ: k = {true_shift}")
    print(f"Шифротекст: {enc[:72]}...")
    ranked = attack_caesar(enc)
    print("Топ-5 кандидатів:")
    for shift, score, dec in ranked[:5]:
        print(f"  k={shift:2d} | chi2={score:7.2f} | {dec[:56]}...")
    best_k, best_score, best_text = ranked[0]
    print(f"Знайдено ключ k = {best_k} (правильно: {best_k == true_shift})")


if __name__ == "__main__":
    main()
