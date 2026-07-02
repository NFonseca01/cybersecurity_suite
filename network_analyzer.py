#!/usr/bin/env python3
"""
N.A.P. - Network Analyzer & Parser (Fines Educativos)
Descripción: Captura paquetes de red locales en crudo (Raw Sockets),
             desempaqueta las cabeceras IP / TCP y analiza el tráfico básico.
"""

import socket
import struct
import sys
import os

def check_root_privileges():
    """El acceso a sockets crudos (SOCK_RAW) requiere privilegios de root en Linux."""
    if os.geteuid() != 0:
        print("[-] Error crítico: Capturar tráfico de red requiere privilegios de Administrador (root).")
        print("    Por favor, ejecútalo usando: sudo python3 network_analyzer.py")
        sys.exit(1)


def unpack_ip_header(packet_data):
    """
    Desempaqueta la cabecera IP (Capa 3 del modelo OSI).
    La cabecera IP estándar mide 20 bytes de largo si no tiene opciones adicionales.
    
    Estructura de desempaquetado usando la librería 'struct':
    - '!' indica formato de red estándar (Big-Endian).
    - 'B' representa 1 Byte (8 bits).
    - 'H' representa un entero de 2 Bytes (16 bits).
    - '4s' representa una cadena de 4 bytes (para las direcciones IP).
    """
    # Extraemos los primeros 20 bytes correspondientes a la cabecera IP
    ip_header_raw = packet_data[:20]
    
    # Formato de desempaquetado:
    # 2Bs (Versión/IHL, Tipo de servicio) + H (Longitud total) + H (Identificación) + 
    # H (Flags/Fragmento) + B (TTL) + B (Protocolo) + H (Checksum) + 4s (IP Origen) + 4s (IP Destino)
    iph = struct.unpack('!BBHHHBBH4s4s', ip_header_raw)
    
    # El primer byte contiene la Versión de IP (4 bits superiores) y la longitud de la cabecera (4 bits inferiores)
    version_and_ihl = iph[0]
    version = version_and_ihl >> 4 # Desplazamos 4 bits a la derecha para aislar la versión
    ihl = version_and_ihl & 0xF    # Máscara binaria para aislar la longitud de la cabecera
    ip_header_length = ihl * 4     # La longitud viene en múltiplos de 4 bytes
    
    protocol = iph[6]              # Código de protocolo (6 = TCP, 17 = UDP, 1 = ICMP)
    
    # Convertimos los bytes empaquetados de las direcciones IP al formato legible clásico (X.X.X.X)
    src_ip = socket.inet_ntoa(iph[8])
    dest_ip = socket.inet_ntoa(iph[9])
    
    return version, ip_header_length, protocol, src_ip, dest_ip


def unpack_tcp_header(packet_data, ip_header_length):
    """
    Desempaqueta la cabecera TCP (Capa 4 del modelo OSI).
    Comienza inmediatamente después de que termina la cabecera IP.
    """
    # Cortamos el paquete para empezar justo donde termina la capa IP
    tcp_header_raw = packet_data[ip_header_length:ip_header_length + 20]
    
    # Formato de desempaquetado:
    # H (Puerto Origen) + H (Puerto Destino) + L (Número de secuencia) + L (Número de ACK) +
    # B (Data Offset/Reservado) + B (Flags) + H (Ventana) + H (Checksum) + H (Puntero Urgente)
    tcph = struct.unpack('!HHLLBBHHH', tcp_header_raw)
    
    src_port = tcph[0]
    dest_port = tcph[1]
    sequence = tcph[2]
    acknowledgement = tcph[3]
    
    # El byte de flags nos permite analizar el tipo de paquete (SYN, ACK, FIN, RST)
    flags = tcph[5]
    
    return src_port, dest_port, sequence, acknowledgement, flags


def start_sniffer():
    """Establece el socket crudo e inicia el bucle de captura y parsing."""
    check_root_privileges()
    
    print("[*] Inicializando socket de red crudo (AF_INET, SOCK_RAW)...")
    try:
        # socket.IPPROTO_TCP nos asegura capturar únicamente paquetes que contengan el protocolo TCP
        sniffer = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
        print("[+] Sniffer activo escuchando en las interfaces del sistema...")
        print("    Presiona Ctrl+C para detener el análisis.")
        print("-" * 65)
        
        packet_count = 0
        while True:
            # Capturamos el paquete en crudo. El búfer de 65535 bytes asegura recibir el tamaño máximo de un paquete IP
            raw_packet, _ = sniffer.recvfrom(65535)
            packet_count += 1
            
            # 1. Parsear Capa de Red (IP)
            version, ip_len, protocol, src_ip, dest_ip = unpack_ip_header(raw_packet)
            
            # 2. Parsear Capa de Transporte (TCP)
            src_port, dest_port, seq, ack, flags = unpack_tcp_header(raw_packet, ip_len)
            
            # Imprimir el análisis estructurado en consola
            print(f"[Paquete #{packet_count}] IPv{version} | {src_ip}:{src_port} ──> {dest_ip}:{dest_port}")
            print(f"    └─ [INFO TCP] Seq: {seq} | Ack: {ack} | Flags Raw: {bin(flags)}")
            
            # Detección de anomalías simple en el tráfico:
            # Si el puerto destino es sospechoso o si detectamos escaneos comunes
            if dest_port == 22:
                print("    ⚠️  [TRÁFICO SSH] Conexión detectada hacia el servicio de administración segura.")
            elif dest_port == 5000:
                print("    🔍 [TRÁFICO AUDITORÍA] Petición dirigida a nuestro entorno web vulnerable.")
                
            print("-" * 65)

    except KeyboardInterrupt:
        print("\n[*] Cerrando socket de red de forma segura. Volviendo...")
    except Exception as e:
        print(f"[-] Ocurrió un error inesperado: {e}")


if __name__ == "__main__":
    print("====================================================")
    print("            NETWORK SNIFFER & TRAFFIC PARSER        ")
    print("====================================================")
    start_sniffer()
