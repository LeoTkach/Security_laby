#!/usr/bin/env python3
"""ЛР №1: повна власна реалізація алгоритму DES без криптографічних бібліотек."""

import math

IP = [
    58, 50, 42, 34, 26, 18, 10, 2,
    60, 52, 44, 36, 28, 20, 12, 4,
    62, 54, 46, 38, 30, 22, 14, 6,
    64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17, 9, 1,
    59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5,
    63, 55, 47, 39, 31, 23, 15, 7,
]

IP_INV = [
    40, 8, 48, 16, 56, 24, 64, 32,
    39, 7, 47, 15, 55, 23, 63, 31,
    38, 6, 46, 14, 54, 22, 62, 30,
    37, 5, 45, 13, 53, 21, 61, 29,
    36, 4, 44, 12, 52, 20, 60, 28,
    35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26,
    33, 1, 41, 9, 49, 17, 57, 25,
]

E = [
    32, 1, 2, 3, 4, 5,
    4, 5, 6, 7, 8, 9,
    8, 9, 10, 11, 12, 13,
    12, 13, 14, 15, 16, 17,
    16, 17, 18, 19, 20, 21,
    20, 21, 22, 23, 24, 25,
    24, 25, 26, 27, 28, 29,
    28, 29, 30, 31, 32, 1,
]

P = [
    16, 7, 20, 21, 29, 12, 28, 17,
    1, 15, 23, 26, 5, 18, 31, 10,
    2, 8, 24, 14, 32, 27, 3, 9,
    19, 13, 30, 6, 22, 11, 4, 25,
]

PC1 = [
    57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18,
    10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22,
    14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4,
]

PC2 = [
    14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4,
    26, 8, 16, 7, 27, 20, 13, 2, 41, 52, 31, 37, 47, 55, 30, 40,
    51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
]

SHIFTS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]

SBOXES = [
    [
        [14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7],
        [0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8],
        [4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0],
        [15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13],
    ],
    [
        [15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10],
        [3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5],
        [0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15],
        [13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9],
    ],
    [
        [10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8],
        [13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1],
        [13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7],
        [1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12],
    ],
    [
        [7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15],
        [13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9],
        [10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4],
        [3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14],
    ],
    [
        [2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9],
        [14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6],
        [4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14],
        [11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3],
    ],
    [
        [12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11],
        [10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8],
        [9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6],
        [4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13],
    ],
    [
        [4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1],
        [13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6],
        [1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2],
        [6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12],
    ],
    [
        [13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7],
        [1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2],
        [7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8],
        [2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11],
    ],
]

# Чотири класичні слабкі та 12 напівслабких ключів DES (без урахування бітів парності)
WEAK_KEYS_HEX = {
    "0101010101010101",
    "fefefefefefefefe",
    "e0e0e0e0f1f1f1f1",
    "1f1f1f1f0e0e0e0e",
}
SEMI_WEAK_KEYS_HEX = {
    "011f011f010e010e", "1f011f010e010e01",
    "01e001e001f101f1", "e001e001f101f101",
    "01fe01fe01fe01fe", "fe01fe01fe01fe01",
    "1fe01fe00ef10ef1", "e01fe01ff10ef10e",
    "1ffe1ffe0efe0efe", "fe1ffe1ffe0efe0e",
    "e0fee0fef1fef1fe", "fee0fee0fef1fef1",
}


def _bytes_to_bits(data: bytes) -> list[int]:
    bits = []
    for byte in data:
        for i in range(7, -1, -1):
            bits.append((byte >> i) & 1)
    return bits


def _bits_to_bytes(bits: list[int]) -> bytes:
    out = bytearray()
    for i in range(0, len(bits), 8):
        b = 0
        for bit in bits[i:i + 8]:
            b = (b << 1) | bit
        out.append(b)
    return bytes(out)


def _permute(bits: list[int], table: list[int]) -> list[int]:
    return [bits[i - 1] for i in table]


def _xor(a: list[int], b: list[int]) -> list[int]:
    return [x ^ y for x, y in zip(a, b)]


def _rotl(bits: list[int], n: int) -> list[int]:
    return bits[n:] + bits[:n]


def _clear_parity(key8: bytes) -> str:
    return bytes(b & 0xFE for b in key8).hex()


def check_weak_key(key8: bytes) -> str | None:
    if len(key8) != 8:
        raise ValueError("Ключ DES має складатися рівно з 8 байт (64 біти)")
    masked = _clear_parity(key8)
    weak_masked = {_clear_parity(bytes.fromhex(h)) for h in WEAK_KEYS_HEX}
    semi_masked = {_clear_parity(bytes.fromhex(h)) for h in SEMI_WEAK_KEYS_HEX}
    if masked in weak_masked:
        return "слабкий ключ (усі 16 підключів однакові або утворюють 2 рівні цикли)"
    if masked in semi_masked:
        return "напівслабкий ключ (парне шифрування еквівалентне розшифруванню)"
    return None


def bit_entropy(bits: list[int]) -> float:
    if not bits:
        return 0.0
    p1 = sum(bits) / len(bits)
    p0 = 1.0 - p1
    h = 0.0
    if p1 > 0:
        h -= p1 * math.log2(p1)
    if p0 > 0:
        h -= p0 * math.log2(p0)
    return h


def generate_subkeys(key8: bytes) -> list[list[int]]:
    bits = _bytes_to_bits(key8)
    cd = _permute(bits, PC1)
    c, d = cd[:28], cd[28:]
    subkeys = []
    for sh in SHIFTS:
        c = _rotl(c, sh)
        d = _rotl(d, sh)
        subkeys.append(_permute(c + d, PC2))
    return subkeys


def feistel(r: list[int], subkey: list[int]) -> list[int]:
    expanded = _xor(_permute(r, E), subkey)
    s_out = []
    for i in range(8):
        chunk = expanded[i * 6:(i + 1) * 6]
        row = (chunk[0] << 1) | chunk[5]
        col = (chunk[1] << 3) | (chunk[2] << 2) | (chunk[3] << 1) | chunk[4]
        val = SBOXES[i][row][col]
        for b in range(3, -1, -1):
            s_out.append((val >> b) & 1)
    return _permute(s_out, P)


def _des_block(block8: bytes, subkeys: list[list[int]]) -> tuple[bytes, list[dict]]:
    permuted = _permute(_bytes_to_bits(block8), IP)
    left, right = permuted[:32], permuted[32:]
    rounds = []
    for idx, k in enumerate(subkeys, 1):
        new_left = right
        f_val = feistel(right, k)
        new_right = _xor(left, f_val)
        left, right = new_left, new_right
        state = left + right
        rounds.append({
            "round": idx,
            "ones": sum(state),
            "p1": round(sum(state) / 64.0, 4),
            "entropy": round(bit_entropy(state), 4),
            "hex": _bits_to_bytes(state).hex(),
        })
    final_bits = _permute(right + left, IP_INV)
    return _bits_to_bytes(final_bits), rounds


def pkcs7_pad(data: bytes, block_size: int = 8) -> bytes:
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len] * pad_len)


def pkcs7_unpad(data: bytes) -> bytes:
    if not data or len(data) % 8 != 0:
        raise ValueError("Некоректна довжина шифротексту")
    pad_len = data[-1]
    if pad_len < 1 or pad_len > 8 or data[-pad_len:] != bytes([pad_len] * pad_len):
        raise ValueError("Некоректне доповнення PKCS#7 (можливо, невірний ключ)")
    return data[:-pad_len]


def encrypt(plaintext: bytes, key8: bytes, reject_weak: bool = True) -> tuple[bytes, list[dict]]:
    reason = check_weak_key(key8)
    if reject_weak and reason:
        raise ValueError(f"Ключ відхилено: {reason}")
    subkeys = generate_subkeys(key8)
    padded = pkcs7_pad(plaintext)
    out = bytearray()
    first_block_rounds = []
    for i in range(0, len(padded), 8):
        blk, rounds = _des_block(padded[i:i + 8], subkeys)
        if i == 0:
            first_block_rounds = rounds
        out.extend(blk)
    return bytes(out), first_block_rounds


def decrypt(ciphertext: bytes, key8: bytes, reject_weak: bool = True) -> tuple[bytes, list[dict]]:
    reason = check_weak_key(key8)
    if reject_weak and reason:
        raise ValueError(f"Ключ відхилено: {reason}")
    if len(ciphertext) % 8 != 0:
        raise ValueError("Шифротекст має бути кратним 8 байтам")
    subkeys = list(reversed(generate_subkeys(key8)))
    out = bytearray()
    first_block_rounds = []
    for i in range(0, len(ciphertext), 8):
        blk, rounds = _des_block(ciphertext[i:i + 8], subkeys)
        if i == 0:
            first_block_rounds = rounds
        out.extend(blk)
    return pkcs7_unpad(bytes(out)), first_block_rounds


if __name__ == "__main__":
    # Перевірка на стандартному тестовому векторі FIPS 46-3 / NBS
    tv_key = bytes.fromhex("133457799BBCDFF1")
    tv_pt = bytes.fromhex("0123456789ABCDEF")
    tv_ct, tv_rounds = _des_block(tv_pt, generate_subkeys(tv_key))
    expected_ct = "85e813540f0ab405"
    print("FIPS vector:", tv_ct.hex(), "match:", tv_ct.hex() == expected_ct)
    assert tv_ct.hex() == expected_ct
    for r in tv_rounds:
        print(f"  Раунд {r['round']:2d}: ones={r['ones']:2d}/64 p1={r['p1']:.4f} H={r['entropy']:.4f}")
