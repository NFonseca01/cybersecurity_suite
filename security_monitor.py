#!/usr/bin/env python3
"""
L.S.M. - Lightweight Security Monitor (Edición Arch/CachyOS)
Descripción: Monitor defensivo que analiza accesos, ejecuciones de sudo
             y anomalías en el sistema leyendo el journal binario de systemd.
"""

import os
import sys
import time
import subprocess

def monitor_logs():
    print("====================================================")
    print("        MONITOR DE SEGURIDAD EN TIEMPO REAL         ")
    print("====================================================")
    
    # Validar privilegios de administración de forma nativa
    if os.geteuid() != 0:
        print("[-] Error: Este script requiere privilegios de root (sudo) para leer el journal.")
        return

    print("[+] Detectado entorno basado en Arch/CachyOS.")
    print("[+] Leyendo eventos de autenticación mediante journalctl...")
    print("[*] Esperando eventos de seguridad... (Ctrl+C para salir)\n")
    
    # Invocamos journalctl de forma continua filtrando por los identificadores de autenticación
    # de los componentes clave del sistema y manteniendo el stream en tiempo real (-f)
    try:
        process = subprocess.Popen(
            ["journalctl", "-f", "-t", "sudo", "-t", "sshd", "-t", "gdm", "-t", "systemd-logind", "-t", "su"],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True
        )
        
        while True:
            line = process.stdout.readline()
            if not line:
                break
            
            line_str = line.strip()
            line_upper = line_str.upper()
            
            # Clasificación visual de eventos críticos mediante códigos de color ANSI
            if "ACCEPTED" in line_upper or "SUCCESS" in line_upper:
                # Verde para accesos validados con éxito
                print(f"[\033[92mACCESO\033[0m] {line_str}")
            elif "FAILED" in line_upper or "INVALID" in line_upper or "AUTHENTICATION FAILURE" in line_upper:
                # Rojo para alertas de fallos o posibles ataques de fuerza bruta
                print(f"[\033[91mALERTA\033[0m] {line_str}")
            elif "COMMAND=" in line_upper:
                # Amarillo para ejecuciones de comandos vía sudo
                print(f"[\033[93mSUDO EXEC\033[0m] {line_str}")
            else:
                # Blanco/estándar para logs informativos de sesión (open/close)
                print(f"[LOG] {line_str}")
                
    except KeyboardInterrupt:
        print("\n[-] Monitorización finalizada por el usuario.")
    except Exception as e:
        print(f"[-] Error crítico al invocar el flujo de journalctl: {e}")

if __name__ == "__main__":
    monitor_logs()
