#!/usr/bin/env python3
"""
S.S.E. - Sovereign Security Ecosystem (Edición Analytics)
Descripción: Panel de control integrado con NumPy y Matplotlib para analizar
             patrones temporales de ataques de denegación/fuerza bruta.
"""

import os
import sys
import subprocess
import time
import json

# Importaciones analíticas dentro del entorno virtual
import numpy as np
import matplotlib.pyplot as plt

# --- CONFIGURACIÓN DE RUTAS DE LOS SUBPROYECTOS ---
SCRIPT_MONITOR = "security_monitor.py"
SCRIPT_APP_WEB = "app.py"
SCRIPT_SCANNER = "scanner.py"
SCRIPT_SNIFFER = "network_analyzer.py"
BINARIO_CPP    = "./port_scanner"


def clearscreen():
    """Limpia la terminal para mantener una interfaz visual organizada."""
    os.system('clear')


def generar_analisis_data():
    """
    MÓDULO ANALÍTICO: Procesa métricas mediante arrays de NumPy y renderiza gráficos.
    Calcula anomalías en los tiempos de respuesta de la aplicación web.
    """
    clearscreen()
    print("====================================================")
    print("      SOCIOTECHNICAL DATA ANALYTICS SYSTEM          ")
    print("====================================================")
    
    if not os.path.exists("metrics.json"):
        print("[-] Error: No existen datos de auditoría previos.")
        print("    Por favor, ejecuta primero la opción 2 (Auditoría Web).")
        input("\nPresiona Enter para volver...")
        return

    # 1. Carga de datos crudos
    with open("metrics.json", "r") as f:
        data = json.load(f)
    
    # 2. Conversión a estructuras vectoriales de NumPy
    latencias = np.array(data["latencies"])
    intentos = data["attempts"]
    
    if len(latencias) < 2:
        print("[-] Datos insuficientes para trazar vectores de correlación estadística.")
        input("\nPresiona Enter...")
        return

    # 3. Operaciones estadísticas vectorizadas con NumPy
    media_respuesta = np.mean(latencias)       # Media aritmética
    desviacion_std  = np.std(latencias)        # Desviación estándar
    tiempo_total    = np.sum(latencias)        # Sumatoria total del tiempo
    
    print(f"[+] Intentos analizados en la ráfaga: {intentos}")
    print(f"[+] Tiempo total de la ráfaga ofensiva: {tiempo_total:.4f} segundos")
    print(f"[+] Latencia media del servidor:       {media_respuesta:.4f} segundos")
    print(f"[+] Desviación estándar (Estabilidad):  {desviacion_std:.4f} segundos")
    print("-" * 52)
    
    # Detectar anomalías: Si una latencia supera la media + 1.5 veces la desviación estándar
    umbral_anomalia = media_respuesta + (1.5 * desviacion_std)
    anomalies = latencias[latencias > umbral_anomalia]
    
    print(f"[🔍 ANÁLISIS DE PATRÓN]:")
    if len(anomalies) > 0:
        print(f"    ⚠️  Detectados {len(anomalies)} picos de degradación en el backend.")
        print("    El servidor muestra síntomas de saturación de sockets durante el ataque.")
    else:
        print("    ✅ El servidor absorbió la ráfaga de peticiones de manera uniforme y estable.")

    # 4. Generación del gráfico estadístico con Matplotlib
    print("\n[*] Renderizando gráficos de dispersión y tendencias...")
    
    plt.figure(figsize=(10, 5))
    
    # Gráfico lineal de la evolución de tiempos de respuesta por petición
    plt.plot(range(1, intentos + 1), latencias, marker='o', color='red', linestyle='--', label='Latencia por Petición')
    # Línea horizontal indicando el promedio calculado por NumPy
    plt.axhline(y=media_respuesta, color='blue', linestyle='-', label=f'Media ({media_respuesta:.3f}s)')
    
    plt.title("Comportamiento del Servidor Web frente a Fuerza Bruta")
    plt.xlabel("Número de Petición Consecutiva")
    plt.ylabel("Tiempo de Respuesta (Segundos)")
    plt.grid(True, linestyle=':', alpha=0.6)
    plt.legend()
    
    # Guardamos la imagen de forma nativa en el directorio de trabajo
    grafico_path = "patron_ataque.png"
    plt.savefig(grafico_path)
    plt.close() # Cerramos la figura para liberar memoria
    
    print(f"[✅ REPORTE VISUAL GENERADO]: Guardado como '{grafico_path}'")
    input("\nPresiona Enter para volver al menú...")


def ejecutar_con_sudo(comando_lista):
    """
    Encapsula la ejecución de herramientas que requieren privilegios root.
    Hereda de forma transparente la sesión actual de sudo.
    """
    if os.geteuid() != 0:
        comando_lista = ["sudo"] + comando_lista
    try:
        subprocess.run(comando_lista)
    except KeyboardInterrupt:
        print("\n[-] Operación cancelada por el usuario.")


def menu_proyecto_2():
    """
    Gestión del Proyecto 2: Lanza app.py en background de forma asíncrona,
    corre el escáner y posteriormente remueve la app liberando el puerto.
    """
    clearscreen()
    print("====================================================")
    print("        PROYECTO 2: WEB AUDITOR (OWASP TOP 10)       ")
    print("====================================================")
    
    if not os.path.exists(SCRIPT_APP_WEB) or not os.path.exists(SCRIPT_SCANNER):
        print(f"[-] Error: Asegúrate de que '{SCRIPT_APP_WEB}' y '{SCRIPT_SCANNER}' estén en este directorio.")
        input("\nPresiona Enter para volver...")
        return

    print("[*] Levantando servidor Flask en segundo plano...")
    
    servidor_proc = None
    try:
        servidor_proc = subprocess.Popen(
            [sys.executable, SCRIPT_APP_WEB],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL
        )
        time.sleep(1.5)
        print("[+] Servidor respondiendo. Iniciando auditoría ofensiva...")
        print("-" * 52)
        
        subprocess.run([sys.executable, SCRIPT_SCANNER])
        
    except Exception as e:
        print(f"[-] Ocurrió un error inesperado al orquestar: {e}")
    finally:
        if servidor_proc:
            servidor_proc.terminate()
            servidor_proc.wait()
            print("\n[+] Entorno sanitizado y puerto 5000 liberado.")
    input("\nPresiona Enter para volver...")


def mostrar_menu_principal():
    """Interfaz CLI interactiva principal."""
    while True:
        clearscreen()
        print("====================================================")
        print("          PANEL DE CONTROL - CONTROL SUITE          ")
        print("====================================================")
        print(f" Directorio actual: {os.getcwd()}")
        print("----------------------------------------------------")
        print(" 1) [Proyecto 1] Monitor de Logs Linux (auth.log)          [SUDO]")
        print(" 2) [Proyecto 2] Auditoría Web (Flask App + OWASP Scanner)")
        print(" 3) [Proyecto 3] Analizador de Red (Raw Socket Sniffer)    [SUDO]")
        print(" 4) [Proyecto 4] Escáner de Puertos Eficiente (C++)")
        print(" 5) 📊 [ANALYTICS] Procesar Patrones de Ataque (NumPy + Plots)")
        print(" 0) Salir de la Suite")
        print("----------------------------------------------------")
        
        opcion = input("Selecciona una opción (0-5): ").strip()
        
        if opcion == "1":
            clearscreen()
            if not os.path.exists(SCRIPT_MONITOR):
                print(f"[-] No se encuentra {SCRIPT_MONITOR}")
                input("\nPresiona Enter...")
                continue
            ejecutar_con_sudo([sys.executable, SCRIPT_MONITOR])
            input("\nPresiona Enter para continuar...")
            
        elif opcion == "2":
            menu_proyecto_2()
            
        elif opcion == "3":
            clearscreen()
            if not os.path.exists(SCRIPT_SNIFFER):
                print(f"[-] No se encuentra {SCRIPT_SNIFFER}")
                input("\nPresiona Enter...")
                continue
            ejecutar_con_sudo([sys.executable, SCRIPT_SNIFFER])
            input("\nPresiona Enter para continuar...")
            
        elif opcion == "4":
            clearscreen()
            print("====================================================")
            print("         PROYECTO 4: C++ HIGH-PERFORMANCE SCANNER    ")
            print("====================================================")
            if not os.path.exists(BINARIO_CPP):
                print(f"[-] No se detectó el binario. Compilando de forma nativa...")
                os.system(f"g++ -O3 port_scanner.cpp -o {BINARIO_CPP.replace('./', '')}")
            
            target = input("Target IP (ej. 127.0.0.1): ").strip()
            p_ini  = input("Puerto inicial (ej. 1): ").strip()
            p_fin  = input("Puerto final (ej. 1000): ").strip()
            
            if target and p_ini and p_fin:
                print("-" * 52)
                subprocess.run([BINARIO_CPP, target, p_ini, p_fin])
            else:
                print("[-] Parámetros inválidos.")
            input("\nPresiona Enter para continuar...")
            
        elif opcion == "5":
            generar_analisis_data()
            
        elif opcion == "0":
            print("\n[*] Cerrando Suite. Sistemas asegurados.")
            sys.exit(0)
        else:
            print("\n[-] Opción no válida. Intenta de nuevo.")
            time.sleep(1.2)


if __name__ == "__main__":
    mostrar_menu_principal()
