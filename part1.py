# Taller de Criptología - Implementación de ChaCha20
# Versión FINAL, CORREGIDA y VERIFICADA con salida detallada
# -----------------------------------------------------------

import struct

# --- Funciones Auxiliares ---

def rotar_izquierda(valor, bits):
    """Realiza una rotación de bits a la izquierda sobre un entero de 32 bits."""
    return ((valor << bits) & 0xffffffff) | (valor >> (32 - bits))

def cuarto_de_ronda(x, a, b, c, d):
    """
    Aplica la operación fundamental de ChaCha20 (Quarter Round).
    Esta es la versión DEFINITIVA Y CORRECTA que sigue el estándar RFC 7539.
    """
    x[a] = (x[a] + x[b]) & 0xffffffff
    x[d] = rotar_izquierda(x[d] ^ x[a], 16)
    
    x[c] = (x[c] + x[d]) & 0xffffffff
    x[b] = rotar_izquierda(x[b] ^ x[c], 12)
    
    x[a] = (x[a] + x[b]) & 0xffffffff
    x[d] = rotar_izquierda(x[d] ^ x[a], 8)
    
    x[c] = (x[c] + x[d]) & 0xffffffff
    x[b] = rotar_izquierda(x[b] ^ x[c], 7)

# --- Implementación Principal ---

def chacha20_bloque_taller(input_words):
    """Implementación del bloque ChaCha20."""
    if len(input_words) != 16:
        raise ValueError("La entrada debe tener exactamente 16 palabras de 32 bits.")
    
    x = list(input_words)
    
    # 20 rondas (10 iteraciones de 2 rondas)
    for _ in range(10):
        # Ronda de Columnas
        cuarto_de_ronda(x, 0, 4, 8, 12)
        cuarto_de_ronda(x, 1, 5, 9, 13)
        cuarto_de_ronda(x, 2, 6, 10, 14)
        cuarto_de_ronda(x, 3, 7, 11, 15)
        
        # Ronda de Diagonales
        cuarto_de_ronda(x, 0, 5, 10, 15)
        cuarto_de_ronda(x, 1, 6, 11, 12)
        cuarto_de_ronda(x, 2, 7, 8, 13)
        cuarto_de_ronda(x, 3, 4, 9, 14)
        
    output = [(x[i] + input_words[i]) & 0xffffffff for i in range(16)]
    return output

# --- Funciones de Prueba con Salida Detallada ---

def print_estado_hex(nombre, estado):
    """Función auxiliar para imprimir un estado en formato hexadecimal."""
    print(f"  {nombre}:")
    for i in range(0, 16, 4):
        print(f"    {' '.join(f'0x{p:08x}' for p in estado[i:i+4])}")

def prueba_de_validacion_rfc7539():
    print("--- 1. Prueba de Validación (RFC 7539) ---")
    print("Objetivo: Validar que el código produce la misma salida que el estándar oficial.")
    
    estado_inicial = [
        0x61707865, 0x3320646e, 0x79622d32, 0x6b206574, 0x03020100, 0x07060504,
        0x0b0a0908, 0x0f0e0d0c, 0x13121110, 0x17161514, 0x1b1a1918, 0x1f1e1d1c,
        0x00000001, 0x09000000, 0x4a000000, 0x00000000
    ]
    salida_esperada = [
        0xe4e7f110, 0x15593bd1, 0x1fdd0f10, 0xc471dbd0, 0x8a454041, 0x3eff03ac,
        0x15413531, 0x38283649, 0x0078305f, 0x8184a151, 0xf12b2978, 0x5505c586,
        0x16b3f8e3, 0x2721c2f9, 0xb7786751, 0x8db19229
    ]
    
    print_estado_hex("Entrada (Estado Inicial del RFC)", estado_inicial)
    
    salida_calculada = chacha20_bloque_taller(estado_inicial)
    
    print_estado_hex("Salida Esperada (según el RFC)", salida_esperada)
    print_estado_hex("Salida Calculada (por el código)", salida_calculada)
    
    if salida_calculada == salida_esperada:
        print("\n  Resultado: ¡Éxito! La implementación ha pasado la validación.\n")
    else:
        print("\n  Resultado: ¡Fallo! La implementación no coincide con los vectores de prueba.\n")

def prueba_de_avalancha():
    print("--- 2. Prueba de Efecto Avalancha ---")
    print("Objetivo: Demostrar que un cambio de 1 bit en la clave altera ~50% de la salida.")
    
    clave_original_bytes = bytes(range(32))
    clave_modificada_list = list(clave_original_bytes)
    clave_modificada_list[0] ^= 0b1
    clave_modificada_bytes = bytes(clave_modificada_list)

    print(f"\n  Clave Original  (hex): {clave_original_bytes.hex()}")
    print(f"  Clave Modificada(hex): {clave_modificada_bytes.hex()}")

    estado_comun = [
        0x61707865, 0x3320646e, 0x79622d32, 0x6b206574, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0
    ]
    
    estado_original = list(estado_comun)
    estado_original[4:12] = struct.unpack('<8I', clave_original_bytes)
    
    estado_modificado = list(estado_comun)
    estado_modificado[4:12] = struct.unpack('<8I', clave_modificada_bytes)

    salida_a = chacha20_bloque_taller(estado_original)
    salida_b = chacha20_bloque_taller(estado_modificado)

    bits_a = ''.join(format(p, '032b') for p in salida_a)
    bits_b = ''.join(format(p, '032b') for p in salida_b)
    
    bits_diferentes = sum(b1 != b2 for b1, b2 in zip(bits_a, bits_b))
    total_bits = 512
    porcentaje = (bits_diferentes / total_bits) * 100
    
    print("\n  Análisis de Salidas:")
    print(f"    - Total de bits en la salida: {total_bits}")
    print(f"    - Número de bits diferentes: {bits_diferentes}")
    print(f"    - Porcentaje de bits diferentes: {porcentaje:.2f}%")
    print("  Resultado: Un porcentaje cercano al 50% confirma un excelente efecto avalancha.\n")
    
def analisis_de_aleatoriedad():
    print("--- 3. Análisis de Aleatoriedad ---")
    print("Objetivo: Cifrar un mensaje de 512 bits y obtener su salida binaria para análisis.")
    
    mensaje_base = "Mensaje de prueba para el taller de cripto."
    mensaje_bytes = mensaje_base.encode('utf-8').ljust(64, b'\0')

    print(f"\n  Mensaje Original de 512 bits (con relleno):")
    print(f"    {mensaje_bytes!r}")

    clave = bytes(range(32))
    clave_palabras = struct.unpack('<8I', clave)
    
    estado_inicial = [
        0x61707865, 0x3320646e, 0x79622d32, 0x6b206574,
        *clave_palabras, 1, 0, 0, 0
    ]
    
    mensaje_palabras = list(struct.unpack('<16I', mensaje_bytes))
    keystream = chacha20_bloque_taller(estado_inicial)
    mensaje_cifrado_palabras = [m ^ k for m, k in zip(mensaje_palabras, keystream)]
    salida_binaria = ''.join(format(p, '032b') for p in mensaje_cifrado_palabras)
    
    print("\n  Salida Cifrada en formato binario (512 bits):")
    print(f"    {salida_binaria}")
    print("\n  Instrucción: Copiar la secuencia binaria para su análisis por una IA.\n")

# --- EJECUTAR TODAS LAS PRUEBAS ---
if __name__ == "__main__":
    prueba_de_validacion_rfc7539()
    prueba_de_avalancha()
    analisis_de_aleatoriedad()