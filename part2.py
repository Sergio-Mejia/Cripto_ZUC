# Taller de Criptología Parte 2
# Sergio Daniel Mejia Carvajal – 20241678005  // Danilo Esteban Sainea Romero – 20241678017 
# ====================================================================

import struct

class LFSR:
    """    Clase que implementa un Registro de Desplazamiento Lineal Retroalimentado (LFSR). """
    def __init__(self, tamano, taps, semilla):
        self.tamano = tamano
        self.taps = taps
        # Asegura que el registro tenga el tamaño correcto, rellenando con ceros si es necesario
        self.registro = (semilla % (2**tamano))

    def paso(self):
        """ Realiza un ciclo del LFSR y devuelve el bit de salida."""
        # 1. Calcula el bit de retroalimentación (feedback) haciendo XOR de los taps
        bit_feedback = 0
        for tap in self.taps:
            bit_feedback ^= (self.registro >> tap) & 1
        
        # 2. Obtiene el bit de salida (el bit menos significativo)
        bit_salida = self.registro & 1
        
        # 3. Desplaza el registro a la derecha
        self.registro >>= 1
        
        # 4. Inserta el bit de feedback en la posición más significativa
        self.registro |= (bit_feedback << (self.tamano - 1))
        
        return bit_salida

def cifrador_css(semilla_40_bits, mensaje_bytes):
    """    Cifra un mensaje utilizando el algoritmo CSS con dos LFSRs."""
    # 1. Dividir la semilla de 40 bits en dos partes
    semilla_lfsr1 = semilla_40_bits >> 24
    semilla_lfsr2 = semilla_40_bits & 0xFFFFFF

    # 2. Inicializar los dos LFSRs con un '1' fijo en el bit más significativo
    lfsr17 = LFSR(17, [0, 1, 4], (1 << 16) | semilla_lfsr1)
    lfsr25 = LFSR(25, [0, 2, 3, 4], (1 << 24) | semilla_lfsr2)
    
    flujo_cifrado = bytearray()
    acarreo = 0
    
    # 3. Generar un byte de flujo de cifrado por cada byte del mensaje
    for _ in range(len(mensaje_bytes)):
        byte1 = 0
        byte2 = 0
        for i in range(8):
            byte1 |= (lfsr17.paso() << i)
            byte2 |= (lfsr25.paso() << i)
            
        suma = byte1 + byte2 + acarreo
        flujo_cifrado.append(suma & 0xFF)
        acarreo = suma >> 8
        
    # 6. Cifrar el mensaje con una operación XOR
    mensaje_cifrado = bytes([m ^ k for m, k in zip(mensaje_bytes, flujo_cifrado)])
    
    # Se devuelve tanto el flujo como el mensaje cifrado para un análisis detallado
    return bytes(flujo_cifrado), mensaje_cifrado

def imprimir_bytes_hex(titulo, data_bytes, bytes_por_linea=16):
    """Función auxiliar para imprimir un bloque de bytes en formato hexadecimal."""
    print(f"\n>> {titulo} ({len(data_bytes)} bytes):")
    hex_string = data_bytes.hex()
    for i in range(0, len(hex_string), bytes_por_linea * 2):
        linea = hex_string[i:i + bytes_por_linea * 2]
        print(f"   {' '.join(linea[j:j+2] for j in range(0, len(linea), 2))}")


def prueba_avalancha_lfsr():
    print("\n===================================")
    print(" PUNTO 1 - EFECTO AVALANCHA (LFSR) ")
    print("===================================")
    
    semilla_original = 0xABCDE12345
    semilla_modificada = semilla_original ^ (1 << 39)

    print("\n--- ENTRADAS ---")
    print(f"Semilla Original   (hex): 0x{semilla_original:010x}")
    print(f"Semilla Original   (bin): {semilla_original:040b}")
    print(f"Semilla Modificada (hex): 0x{semilla_modificada:010x}")
    print(f"Semilla Modificada (bin): {semilla_modificada:040b}")

    mensaje = b'\x00' * 64
    
    _, salida1 = cifrador_css(semilla_original, mensaje)
    _, salida2 = cifrador_css(semilla_modificada, mensaje)

    imprimir_bytes_hex("Salida Cifrada con Semilla Original", salida1)
    imprimir_bytes_hex("Salida Cifrada con Semilla Modificada", salida2)

    bits_salida1 = ''.join(format(byte, '08b') for byte in salida1)
    bits_salida2 = ''.join(format(byte, '08b') for byte in salida2)
    
    total_bits = len(bits_salida1)
    diferencia_bits = sum(b1 != b2 for b1, b2 in zip(bits_salida1, bits_salida2))
    porcentaje = (diferencia_bits / total_bits) * 100

    print("\n--- ANÁLISIS DE AVALANCHA ---")
    print(f"Total de bits comparados: {total_bits}")
    print(f"Número de bits diferentes: {diferencia_bits}")
    print(f"Porcentaje de diferencia: {porcentaje:.2f}%")
    
def analisis_aleatoriedad_lfsr():
    print("\n==========================================")
    print(" PUNTO 2 - ANÁLISIS DE ALEATORIEDAD (LFSR) ")
    print("==========================================")
    
    mensaje_original = "Mensaje de prueba para el taller de cripto."
    mensaje_en_bytes = mensaje_original.encode('utf-8').ljust(64, b'\0')

    print("\n--- ENTRADAS ---")
    print(f"Mensaje Original: \"{mensaje_original}\"")
    print(f"Mensaje en bytes (con relleno): {mensaje_en_bytes!r}")
    
    semilla_ejemplo = 0x123456789A
    print(f"Semilla utilizada (hex): 0x{semilla_ejemplo:010x}")

    flujo_de_cifrado, mensaje_cifrado = cifrador_css(semilla_ejemplo, mensaje_en_bytes)
    
    print("\n--- PROCESO DE CIFRADO ---")
    imprimir_bytes_hex("Flujo de Cifrado (Keystream) generado", flujo_de_cifrado)
    imprimir_bytes_hex("Mensaje Cifrado Final (Mensaje XOR Keystream)", mensaje_cifrado)
    
    salida_binaria = ''.join(format(byte, '08b') for byte in mensaje_cifrado)
    
    print("\n--- SALIDA FINAL PARA ANÁLISIS ---")
    print(">> Salida cifrada (512 bits en binario):")
    print(salida_binaria)
    
# --- EJECUCIÓN COMPLETA DE TODAS LAS PRUEBAS ---
if __name__ == "__main__":
    prueba_avalancha_lfsr()
    analisis_aleatoriedad_lfsr()