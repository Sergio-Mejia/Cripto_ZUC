from binascii import hexlify
from pyzuc import zuc_eea3

def generate_zuc_keystream(key: bytes, count: int, bearer: int, direction: int, length_bits: int) -> bytes:

    null_data = bytes((length_bits + 7) // 8) 
    keystream = zuc_eea3(key, count, bearer, direction, length_bits, null_data)
    return keystream

def show_keystream_info(keystream: bytes):
    print("\n=== Keystream generado (ZUC) ===")
    for i in range(0, len(keystream), 4):
        block = keystream[i:i+4]
        if len(block) < 4:
            # Rellenar último bloque si no llega a 4 bytes
            block = block.ljust(4, b'\x00')
        block_hex = hexlify(block).decode()
        block_bin = ''.join(f"{b:08b}" for b in block)
        print(f"Bloque {i//4:02d}: HEX={block_hex}  BIN={block_bin}")

def zuc_encrypt_message():
    print("=== CIFRADO Y DESCIFRADO ZUC (EEA3) ===\n")

    # --- Parámetros ---
    mensaje = "mensaje de prueba para el taller de cripto"
    key_hex = "000102030405060708090A0B0C0D0E0F"
    iv_hex  = "101112131415161718191A1B1C1D1E1F"

    key = bytes.fromhex(key_hex)
    iv = bytes.fromhex(iv_hex)
    data = mensaje.encode("utf-8")

    # Derivar parámetros del IV (modo simplificado)
    count = int.from_bytes(iv[:4], "big")
    bearer = iv[4] & 0b11111
    direction = 0
    length_bits = len(data) * 8

    print(f"Mensaje original: {mensaje}")
    print(f"Clave (HEX):  {key_hex}")
    print(f"IV (HEX):     {iv_hex}\n")

    # --- Generar keystream ---
    keystream = generate_zuc_keystream(key, count, bearer, direction, length_bits)
    show_keystream_info(keystream)

    # --- Cifrado ---
    ciphertext = zuc_eea3(key, count, bearer, direction, length_bits, data)
    print("\n=== Resultado del cifrado ===")
    print(f"Texto cifrado (HEX): {hexlify(ciphertext).decode()}\n")

    # --- Descifrado ---
    decrypted = zuc_eea3(key, count, bearer, direction, length_bits, ciphertext)
    print(f"Texto descifrado: {decrypted.decode('utf-8')}")

if __name__ == "__main__":
    zuc_encrypt_message()