
from binascii import hexlify

try:
    from pyzuc import zuc_eea3
except Exception as e:
    raise SystemExit(
        "No se pudo importar pyzuc. Asegúrate de haber instalado CryptoMobile "
        "(https://github.com/mitshell/CryptoMobile). Error: " + str(e)
    )

def hexbytes(h: str) -> bytes:
    """Convierte un string hexadecimal en bytes (sin espacios)"""
    h_clean = "".join(h.split())
    return bytes.fromhex(h_clean)

def bytes_to_bin(b: bytes) -> str:
    """Convierte bytes a binario formateado (agrupado en bytes)"""
    return " ".join(f"{byte:08b}" for byte in b)

def int_to_bin(n: int, bits: int) -> str:
    """Convierte un entero a cadena binaria con longitud fija"""
    return format(n, f"0{bits}b")

def validate_testset1():
    print("=== VALIDACIÓN ZUC EEA3 — Test Set 1 (3GPP TS 33.401 C.1.1) ===\n")

    # Parámetros del test
    key_hex = "d3c5d592327fb11c4035c6680af8c6d1"
    count_hex = "398a59b4"
    bearer_hex = "15"
    direction = 1
    length_bits = 253
    pt_hex = "981ba6824c1bfb1ab485472029b71d808ce33e2cc3c0b5fc1f3de8a6dc66b1f0"
    expected_ct_hex = "e9fed8a63d155304d71df20bf3e82214b20ed7dad2f233dc3c22d7bdeeed8e78"

    # Conversión a bytes e ints
    key = hexbytes(key_hex)
    plaintext = hexbytes(pt_hex)
    expected_ct = hexbytes(expected_ct_hex)
    count = int(count_hex, 16)
    bearer = int(bearer_hex, 16)

    # Mostrar parámetros en HEX y BIN
    print("Parámetros de entrada:")
    print(f"Key (128 bits):")
    print(f"  HEX: {key_hex}")
    print(f"  BIN: {bytes_to_bin(key)}\n")

    print(f"Count (32 bits):")
    print(f"  HEX: {count_hex}")
    print(f"  BIN: {int_to_bin(count, 32)}\n")

    print(f"Bearer (5 bits):")
    print(f"  HEX: {bearer_hex}")
    print(f"  BIN: {int_to_bin(bearer, 5)}\n")

    print(f"Direction (1 bit):")
    print(f"  DEC: {direction}")
    print(f"  BIN: {int_to_bin(direction, 1)}\n")

    print(f"Length (bits): {length_bits}\n")

    print(f"Plaintext:")
    print(f"  HEX: {pt_hex}")
    print(f"  BIN: {bytes_to_bin(plaintext)}\n")

    print(f"Ciphertext esperado:")
    print(f"  HEX: {expected_ct_hex}")
    print(f"  BIN: {bytes_to_bin(expected_ct)}\n")

    # Ejecución del algoritmo EEA3 (ZUC)
    try:
        ct = zuc_eea3(key, count, bearer, direction, length_bits, plaintext)
    except TypeError as te:
        raise SystemExit(
            "Error llamando a zuc_eea3. Verifica la firma de la función. "
            "Detalle: " + str(te)
        )

    print(f"Ciphertext calculado:")
    print(f"  HEX: {hexlify(ct).decode()}")
    print(f"  BIN: {bytes_to_bin(ct)}\n")

    # Comparación final
    if hexlify(ct).decode() == expected_ct_hex:
        print("✅ Resultado: Coincide con el Test Set 1 (C.1.1)")
    else:
        print("❌ Resultado: No coincide con el Test Set 1 (C.1.1)")
        minlen = min(len(expected_ct), len(ct))
        for i in range(minlen):
            if expected_ct[i] != ct[i]:
                print(f"  Diferencia en byte {i}: esperado={expected_ct[i]:02x}, obtenido={ct[i]:02x}")

if __name__ == "__main__":
    validate_testset1()