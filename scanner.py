#!/usr/bin/env python3
"""
L.W.S. - Lightweight Web Scanner
Descripción: Herramienta de auditoría que testea la API de login contra
             parámetros de OWASP Top 10 (SQL Injection y Fuerza Bruta).
"""

import requests
import json

TARGET_URL = "http://127.0.0.1:5000/api/login"

def run_sqli_test():
    """
    Prueba si el endpoint es vulnerable a SQL Injection.
    Envía un payload clásico diseñado para bypassear la autenticación: ' OR '1'='1
    """
    print("\n[*] Iniciando Fase 1: Test de Inyección SQL (OWASP A03)...")
    
    # Este payload altera la lógica del WHERE haciendo que siempre sea verdadero
    sqli_payload = {
        "username": "admin' OR '1'='1",
        "password": "cualquier_cosa"
    }
    
    try:
        response = requests.post(TARGET_URL, json=sqli_payload, timeout=5)
        
        # Si el servidor responde con 200 OK y devuelve datos del admin, la vulnerabilidad existe
        if response.status_code == 200 and "success" in response.text:
            print("[❌ VULNERABLE] ¡SQL Injection exitoso!")
            print(f"    -> Payload utilizado: {sqli_payload['username']}")
            print(f"    -> Respuesta del servidor: {response.json().get('data')}")
            return {"vulnerability": "SQL Injection", "status": "VULNERABLE", "risk": "CRITICAL"}
        else:
            print("[✅ SEGURO] El backend rechazó el payload de inyección SQL o no alteró su lógica.")
            return {"vulnerability": "SQL Injection", "status": "SECURE", "risk": "NONE"}
            
    except requests.exceptions.ConnectionError:
        print("[-] Error: No se pudo conectar con la aplicación web. ¿Está encendido app.py?")
        return None


def run_brute_force_test():
    print("\n[*] Iniciando Fase 2: Test de Fuerza Bruta (OWASP A07)...")
    wordlist = ["123456", "password", "admin123", "P4ssw0rd_Secreta_2026", "qwerty"]
    username = "admin"
    
    timestamps = []
    success_auth = False
    
    for password in wordlist:
        payload = {"username": username, "password": password}
        # Registramos el tiempo exacto antes de enviar la petición con alta precisión
        t_start = time.time() 
        
        try:
            response = requests.post(TARGET_URL, json=payload, timeout=5)
            t_end = time.time()
            # Guardamos la duración de la petición (Latencia del servidor bajo ataque)
            timestamps.append(t_end - t_start)
            
            if response.status_code == 200:
                print(f"[💥 ÉXITO] Contraseña comprometida: '{password}'")
                success_auth = True
                break
        except requests.exceptions.ConnectionError:
            print("[-] Conexión interrumpida.")
            return None
            
    # --- NUEVO: Exportamos las métricas crudas para NumPy ---
    with open("metrics.json", "w") as f:
        json.dump({"latencies": timestamps, "attempts": len(timestamps)}, f)

    if success_auth:
        return {"vulnerability": "Broken Authentication", "status": "VULNERABLE", "risk": "HIGH"}
    return {"vulnerability": "Broken Authentication", "status": "SECURE", "risk": "NONE"}
            
    # Reporte de resultados de fuerza bruta
    if success_auth:
        print("[❌ VULNERABLE] El sistema permitió adivinar contraseñas sin aplicar bloqueos (Rate Limiting).")
        return {"vulnerability": "Broken Authentication / Brute Force", "status": "VULNERABLE", "risk": "HIGH"}
    else:
        print("[✅ SEGURO] No se encontraron credenciales válidas en el diccionario.")
        return {"vulnerability": "Broken Authentication", "status": "SECURE", "risk": "NONE"}


def generate_report(results):
    """
    Genera un reporte técnico estructurado en formato Markdown basándose en los resultados obtenidos.
    """
    print("\n" + "="*50)
    print("           GENERANDO REPORTE TÉCNICO DE AUDITORÍA         ")
    print("="*50)
    
    filename = "security_report.md"
    with open(filename, "w") as f:
        f.write("# REPORT DE AUDITORÍA DE SEGURIDAD (OWASP TOP 10)\n\n")
        f.write(f"**Objetivo:** {TARGET_URL}\n")
        f.write("| Vulnerabilidad | Estado | Riesgo |\n")
        f.write("| --- | --- | --- |\n")
        
        for res in results:
            if res:
                f.write(f"| {res['vulnerability']} | **{res['status']}** | {res['risk']} |\n")
                
    print(f"[+] Auditoría finalizada. Reporte guardado con éxito en: {filename}")


# --- CONTROLADOR PRINCIPAL DEL ESCÁNER ---
if __name__ == "__main__":
    print("====================================================")
    print("          WEB VULNERABILITY AUDITOR BENCH           ")
    print("====================================================")
    
    audit_results = []
    
    # 1. Ejecutar pruebas
    sqli_res = run_sqli_test()
    if sqli_res: audit_results.append(sqli_res)
        
    bf_res = run_brute_force_test()
    if bf_res: audit_results.append(bf_res)
    
    # 2. Consolidar métricas y generar reporte
    if audit_results:
        generate_report(audit_results)
