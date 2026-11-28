import time
import requests

BASE_URL = "http://127.0.0.1:8000"

ESCENARIOS = [
    # 1. Tráfico legítimo de productores del Cantón Tisaleo
    {
        "nombre": "Consulta Legítima de Inventario (Mora de Castilla)",
        "metodo": "GET",
        "ruta": "/api/v1/inventario?sector=Alobamba",
        "headers": {"X-Forwarded-For": "190.152.14.21", "User-Agent": "Mozilla/5.0 (Windows NT 10.0)"},
        "json": None
    },
    # 2. Inyección SQL (SQLi) -> STRIDE: Tampering (Crítico 9.4)
    {
        "nombre": "Ataque de Inyección SQL (Bypass Login)",
        "metodo": "POST",
        "ruta": "/api/v1/auth/login",
        "headers": {"X-Forwarded-For": "45.133.1.88", "User-Agent": "sqlmap/1.7.2#stable"},
        "json": {"username": "admin_tisaleo' OR '1'='1' --", "password": "x"}
    },
    {
        "nombre": "Ataque de Inyección SQL (UNION SELECT en Inventario)",
        "metodo": "GET",
        "ruta": "/api/v1/inventario?variedad=Castilla' UNION SELECT username, password_hash FROM usuarios_senuelo --",
        "headers": {"X-Forwarded-For": "45.133.1.88", "User-Agent": "Mozilla/5.0"},
        "json": None
    },
    # 3. Cross-Site Scripting (XSS) -> STRIDE: Tampering (Alto 8.1)
    {
        "nombre": "Inyección Cross-Site Scripting (XSS almacenado en Lote)",
        "metodo": "POST",
        "ruta": "/api/v1/inventario",
        "headers": {"X-Forwarded-For": "185.220.101.44", "User-Agent": "Mozilla/5.0"},
        "json": {
            "codigo_lote": "LOTE-XSS-999",
            "producto": "<script>alert(document.cookie)</script>",
            "variedad": "Castilla",
            "productor": "Atacante Externo",
            "sector": "Tisaleo",
            "cantidad_gavetas": 10,
            "precio_unitario_usd": 12.0,
            "calidad_exportacion": True
        }
    },
    # 4. Escalamiento de Privilegios -> STRIDE: Elevation of Privilege (Crítico 9.2)
    {
        "nombre": "Intento de Escalamiento de Privilegios (Inyección rol: admin)",
        "metodo": "POST",
        "ruta": "/api/v1/auth/register",
        "headers": {"X-Forwarded-For": "103.145.13.90", "User-Agent": "Curl/8.1"},
        "json": {
            "username": "hacker_root",
            "correo": "root@exploit.org",
            "password": "RootPassword123!",
            "rol": "admin",
            "asociacion": "Infiltración Perimetral"
        }
    },
    # 5. Path Traversal -> STRIDE: Information Disclosure (Alto 7.8)
    {
        "nombre": "Ataque Path Traversal (Lectura de /etc/passwd)",
        "metodo": "GET",
        "ruta": "/api/v1/inventario?sector=../../../../etc/passwd",
        "headers": {"X-Forwarded-For": "91.240.118.172", "User-Agent": "Nikto/2.1.6"},
        "json": None
    },
    # 6. Escaneo Automatizado (OWASP ZAP y Nmap) -> STRIDE: Information Disclosure (Medio 6.8)
    {
        "nombre": "Reconocimiento Automatizado con OWASP ZAP",
        "metodo": "GET",
        "ruta": "/api/v1/inventario",
        "headers": {"X-Forwarded-For": "172.18.0.5", "User-Agent": "Mozilla/5.0 (compatible; OWASP ZAP/2.14.0)"},
        "json": None
    },
    {
        "nombre": "Escaneo de Servicios Web con Nmap NSE",
        "metodo": "GET",
        "ruta": "/api/v1/auth/me",
        "headers": {"X-Forwarded-For": "172.18.0.9", "User-Agent": "Mozilla/5.0 (compatible; Nmap Scripting Engine)"},
        "json": None
    }
]

def ejecutar_simulacion():
    print("=" * 72)
    print(" INICIANDO SIMULADOR DE ATAQUES PERIMETRALES - HONEYPOT CANTÓN TISALEO")
    print("=" * 72)

    for i, esc in enumerate(ESCENARIOS, start=1):
        url = f"{BASE_URL}{esc['ruta']}"
        if esc["metodo"] == "GET":
            resp = requests.get(url, headers=esc["headers"], timeout=10)
        else:
            resp = requests.post(url, headers=esc["headers"], json=esc["json"], timeout=10)
        print(f"[{i:02d}] {esc['nombre']} | IP: {esc['headers']['X-Forwarded-For']} -> HTTP {resp.status_code}")
        time.sleep(0.25)

    # 7. Ráfaga de Fuerza Bruta (Hydra) en /api/v1/auth/login -> STRIDE: Spoofing (Alto 8.5)
    print("\n[+] Lanzando ráfaga de Fuerza Bruta (Diccionario Hydra) contra /api/v1/auth/login...")
    for intento in range(1, 6):
        resp = requests.post(
            f"{BASE_URL}/api/v1/auth/login",
            headers={"X-Forwarded-For": "198.51.100.77", "User-Agent": "Hydra v9.4"},
            json={"username": "prod_mora_alobamba", "password": f"ClaveFalsa_{intento}"},
            timeout=10
        )
        print(f"    -> Intento Fuerza Bruta #{intento} | IP: 198.51.100.77 -> HTTP {resp.status_code} (Token Señuelo Entregado)")
        time.sleep(0.2)

    resumen = requests.get(f"{BASE_URL}/api/v1/auditoria/resumen", timeout=10).json()
    print("\n" + "=" * 72)
    print(" RESUMEN FORENSE REGISTRADO EN EL HONEYPOT (STRIDE & MAGERIT):")
    print(f" * Total Peticiones Interceptadas : {resumen['total_peticiones_interceptadas']}")
    print(f" * Total Amenazas Detectadas      : {resumen['total_amenazas_detectadas']}")
    print(f" * Tasa de Detección              : {resumen['tasa_deteccion_porcentaje']}%")
    print(f" * Riesgo Promedio MAGERIT        : {resumen['riesgo_promedio_magerit']} / 10")
    print("=" * 72)

if __name__ == "__main__":
    ejecutar_simulacion()