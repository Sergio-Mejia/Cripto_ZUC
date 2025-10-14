from binascii import hexlify
from pyzuc import zuc_eea3

def zuc_encrypt_message():
    print("=== CIFRADO Y DESCIFRADO ZUC (EEA3) ===\n")

    mensaje = "mensaje de prueba para el taller de cripto"
    key_hex = "000102030405060708090A0B0C0D0E0F"
    iv_hex  = "101112131415161718191A1B1C1D1E1F"

    key = bytes.fromhex(key_hex)
    iv = bytes.fromhex(iv_hex)
    data = mensaje.encode("utf-8")

    # En EEA3, el IV se divide en partes: COUNT (32 bits), BEARER (5 bits), DIRECTION (1 bit)
    # y el resto se usa internamente. Para un test personalizado, puedes usar valores fijos:
    count = int.from_bytes(iv[:4], "big")
    bearer = iv[4] & 0b11111 
    direction = 0 
    length_bits = len(data) * 8

    # --- CIFRADO ---
    ciphertext = zuc_eea3(key, count, bearer, direction, length_bits, data)
    print(f"Mensaje original: {mensaje}")
    print(f"Clave (HEX):  {key_hex}")
    print(f"IV (HEX):     {iv_hex}\n")
    print(f"Texto cifrado (HEX): {hexlify(ciphertext).decode()}\n")

    # --- DESCIFRADO ---
    decrypted = zuc_eea3(key, count, bearer, direction, length_bits, ciphertext)
    print(f"Texto descifrado: {decrypted.decode('utf-8')}")

if __name__ == "__main__":
    zuc_encrypt_message()
