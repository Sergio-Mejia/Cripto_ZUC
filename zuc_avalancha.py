from binascii import hexlify
from pyzuc import zuc_eea3

def generate_zuc_keystream(key: bytes, count: int, bearer: int, direction: int, length_bits: int) -> bytes:
    """Genera el keystream de ZUC (EEA3) usando un bloque nulo."""
    null_data = bytes((length_bits + 7) // 8)
    return zuc_eea3(key, count, bearer, direction, length_bits, null_data)

def zuc_encrypt_message(key_hex: str, iv_hex: str, message: str):
    """Cifra un mensaje usando ZUC EEA3."""
    key = bytes.fromhex(key_hex)
    iv = bytes.fromhex(iv_hex)
    data = message.encode("utf-8")

    count = int.from_bytes(iv[:4], "big")
    bearer = iv[4] & 0b11111
    direction = 0
    length_bits = len(data) * 8

    ciphertext = zuc_eea3(key, count, bearer, direction, length_bits, data)
    return ciphertext

def avalanche_test_key(key_hex: str, iv_hex: str, message: str):
    """
    Realiza la prueba de avalancha: cambia 1 bit en la clave y mide cuántos bits cambian en el cifrado.
    """
    print("\n=== PRUEBA DE AVALANCHA (Cambio de 1 bit en la clave) ===")
    key_bytes = bytes.fromhex(key_hex)
    key_bit_length = len(key_bytes) * 8

    # Cifrado base
    original_ct = zuc_encrypt_message(key_hex, iv_hex, message)

    # Cambiar un solo bit de la clave (bit 0 -> 1)
    bit_to_flip = 0
    modified_key = bytearray(key_bytes)
    modified_key[bit_to_flip // 8] ^= (1 << (7 - (bit_to_flip % 8)))  # invertir bit más significativo

    modified_ct = zuc_encrypt_message(modified_key.hex(), iv_hex, message)

    # Comparar bits distintos
    original_bits = ''.join(f'{b:08b}' for b in original_ct)
    modified_bits = ''.join(f'{b:08b}' for b in modified_ct)

    diffs = sum(o != m for o, m in zip(original_bits, modified_bits))
    total_bits = len(original_bits)
    ratio = (diffs / total_bits) * 100

    print(f"Bit cambiado en la clave: {bit_to_flip}")
    print(f"Bits totales del cifrado: {total_bits}")
    print(f"Bits diferentes: {diffs}")
    print(f"Porcentaje de avalancha: {ratio:.2f}%")

def keystream_analysis(key_hex: str, iv_hex: str, bits: int = 1024):
    """
    Análisis estadístico del keystream: cuenta la proporción de 1s y 0s.
    """
    print("\n=== ANÁLISIS ESTADÍSTICO DEL KEYSTREAM ===")

    key = bytes.fromhex(key_hex)
    iv = bytes.fromhex(iv_hex)
    count = int.from_bytes(iv[:4], "big")
    bearer = iv[4] & 0b11111
    direction = 0

    keystream = generate_zuc_keystream(key, count, bearer, direction, bits)
    bits_str = ''.join(f"{b:08b}" for b in keystream)[:bits]

    ones = bits_str.count("1")
    zeros = bits_str.count("0")
    total = len(bits_str)

    print(f"Bits generados: {total}")
    print(f"1s: {ones}  ({(ones/total)*100:.2f}%)")
    print(f"0s: {zeros}  ({(zeros/total)*100:.2f}%)")

    bias = abs(ones - zeros) / total
    print(f"Sesgo (bias): {bias:.4f}")
    if bias < 0.01:
        print("✅ El keystream es estadísticamente balanceado.")
    else:
        print("⚠️ Posible sesgo en la secuencia de bits.")

def main():
    mensaje = "mensaje de prueba para el taller de cripto"
    key_hex = "000102030405060708090A0B0C0D0E0F"
    iv_hex  = "101112131415161718191A1B1C1D1E1F"

    print("=== CIFRADO ZUC CON ANÁLISIS ===")
    print(f"Mensaje: {mensaje}")
    print(f"Clave:   {key_hex}")
    print(f"IV:      {iv_hex}")

    # Cifrado normal
    ct = zuc_encrypt_message(key_hex, iv_hex, mensaje)
    print("\nTexto cifrado (HEX):", hexlify(ct).decode())

    # Pruebas
    avalanche_test_key(key_hex, iv_hex, mensaje)
    keystream_analysis(key_hex, iv_hex, bits=2048)

if __name__ == "__main__":
    main()
