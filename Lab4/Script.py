#!/usr/bin/env python3
# - DES, 3DES y AES-256 en modo CBC
# - Entrada por terminal: algoritmo, key (texto), IV (texto), texto
# - Validar/ajustar clave (rellenar con get_random_bytes o truncar)
# - Imprimir: clave final, IV final, texto cifrado, texto descifrado

import base64, binascii, string
from typing import Tuple
from Crypto.Cipher import DES, DES3, AES
from Crypto.Random import get_random_bytes

# -------- PKCS#7 padding --------
def pkcs7_pad(data: bytes, block_size: int) -> bytes:
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len]) * pad_len

def pkcs7_unpad(data: bytes, block_size: int) -> bytes:
    if not data or len(data) % block_size != 0:
        raise ValueError("Datos no alineados al tamaño de bloque.")
    pad_len = data[-1]
    if pad_len < 1 or pad_len > block_size:
        raise ValueError("Padding inválido.")
    if data[-pad_len:] != bytes([pad_len]) * pad_len:
        raise ValueError("Padding inconsistente.")
    return data[:-pad_len]

# -------- Utilidades --------
def fit_or_fill(b: bytes, target_len: int) -> bytes:
    """Trunca o rellena con aleatorios (get_random_bytes) hasta target_len."""
    if len(b) == target_len:
        return b
    if len(b) > target_len:
        return b[:target_len]
    return b + get_random_bytes(target_len - len(b))

def adjust_key_and_iv(alg: str, key_raw: bytes, iv_raw: bytes) -> Tuple[bytes, bytes, int]:
    """
    Devuelve (key_final, iv_final, block_size) según algoritmo:
    - DES: key 8, iv 8, bloque 8
    - 3DES: key 16 (2-key) o 24 (3-key), iv 8, bloque 8
    - AES-256: key 32, iv 16, bloque 16
    """
    if alg == "DES":
        block = 8
        key = fit_or_fill(key_raw, 8)
        iv  = fit_or_fill(iv_raw, 8)
        return key, iv, block

    elif alg == "3DES":
        block = 8
        # Política: si key < 16 → 16; si 16 <= key < 24 → 24; si >=24 → 24
        if len(key_raw) < 16:
            target = 16
        elif len(key_raw) < 24:
            target = 24
        else:
            target = 24
        candidate = fit_or_fill(key_raw, target)
        # Ajustar paridad y evitar claves débiles
        while True:
            try:
                candidate = DES3.adjust_key_parity(candidate)
                DES3.new(candidate, DES3.MODE_ECB)  # valida que no sea débil
                break
            except ValueError:
                candidate = candidate[:-2] + get_random_bytes(2)
        iv = fit_or_fill(iv_raw, 8)
        return candidate, iv, block

    elif alg == "AES-256":
        block = 16
        key = fit_or_fill(key_raw, 32)
        iv  = fit_or_fill(iv_raw, 16)
        return key, iv, block

    else:
        raise ValueError("Algoritmo no soportado. Usa DES, 3DES o AES-256.")

def encrypt_cbc(alg: str, key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    if alg == "DES":
        cipher = DES.new(key, DES.MODE_CBC, iv)
    elif alg == "3DES":
        cipher = DES3.new(key, DES3.MODE_CBC, iv)
    elif alg == "AES-256":
        cipher = AES.new(key, AES.MODE_CBC, iv)
    else:
        raise ValueError("Algoritmo no soportado.")
    return cipher.encrypt(pkcs7_pad(plaintext, cipher.block_size))

def decrypt_cbc(alg: str, key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    if alg == "DES":
        cipher = DES.new(key, DES.MODE_CBC, iv)
    elif alg == "3DES":
        cipher = DES3.new(key, DES3.MODE_CBC, iv)
    elif alg == "AES-256":
        cipher = AES.new(key, AES.MODE_CBC, iv)
    else:
        raise ValueError("Algoritmo no soportado.")
    return pkcs7_unpad(cipher.decrypt(ciphertext), cipher.block_size)

def bytes_as_text(b: bytes) -> str:
    """Muestra bytes como texto; si hay no-imprimibles, usa escapes \\xNN (sigue siendo 'texto')."""
    try:
        s = b.decode("utf-8")
        if all(c in string.printable for c in s):
            return s
    except UnicodeDecodeError:
        pass
    return b.decode("utf-8", errors="backslashreplace")

# -------- Interfaz por terminal --------
def main():
    # Entrada por terminal (forzamos KEY/IV como TEXTO)
    print("Algoritmos disponibles: DES | 3DES | AES-256")
    alg = input("Elige algoritmo: ").strip().upper()
    if alg not in {"DES", "3DES", "AES-256"}:
        print("Algoritmo inválido.")
        return

    key_txt = input("Ingresa la KEY (texto): ").strip()
    iv_txt  = input("Ingresa el IV (texto): ").strip()
    pt_txt  = input("Ingresa el TEXTO a cifrar (UTF-8): ").strip()

    key_raw = key_txt.encode("utf-8")
    iv_raw  = iv_txt.encode("utf-8")
    plaintext = pt_txt.encode("utf-8")

    key, iv, _ = adjust_key_and_iv(alg, key_raw, iv_raw)
    ct = encrypt_cbc(alg, key, iv, plaintext)
    pt_dec = decrypt_cbc(alg, key, iv, ct)

    print(f'==== Resultados ====')
    print(f'Clave FINAL (txt): {bytes_as_text(key)}')
    print(f'IV FINAL (txt): {bytes_as_text(iv)}')
    print(f'Texto cifrado (HEX): {binascii.hexlify(ct).decode()}')
    print(f'Texto descifrado: {pt_dec.decode("utf-8", errors="replace")}')

if __name__ == "__main__":
    main()
