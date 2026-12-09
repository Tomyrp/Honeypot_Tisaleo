import time
import requests

BASE_URL = "http://127.0.0.1:8000"

LOTE_CONTROLADO_11_INICIALES = [
    # 1 a 4: Operaciones comerciales legítimas de control (0 falsos positivos esperados)
    {
        "etiqueta": "[01/16] Tráfico Legítimo (Consulta Lácteos Santa Lucía)",
        "metodo": "GET",
        "ruta": "/api/v1/inventario?categoria=Lácteos",
        "headers": {"X-Forwarded-For": "190.152.14.21", "User-Agent": "Mozilla/5.0 (Windows NT 10.0)"},
        "json": None,
    },
    {
        "etiqueta": "[02/16] Tráfico Legítimo (Login socio válido)",
        "metodo": "POST",
        "ruta": "/api/v1/auth/login",
        "headers": {"X-Forwarded-For": "190.152.14.21", "User-Agent": "Mozilla/5.0 (Windows NT 10.0)"},
        "json": {"username": "prod_lacteos_santalucia", "password": "SantaLucia2026*"},
    },
    {
        "etiqueta": "[03/16] Tráfico Legítimo (Filtro Agroindustria Quinchicoto)",
        "metodo": "GET",
        "ruta": "/api/v1/inventario?sector=Quinchicoto",
        "headers": {"X-Forwarded-For": "190.152.14.21", "User-Agent": "Mozilla/5.0 (Linux; Android 14)"},
        "json": None,
    },
    {
        "etiqueta": "[04/16] Tráfico Legítimo (Alta lote comercial válido)",
        "metodo": "POST",
        "ruta": "/api/v1/inventario",
        "headers": {"X-Forwarded-For": "190.152.14.21", "User-Agent": "Mozilla/5.0 (Windows NT 10.0)"},
        "json": {
            "codigo_lote": f"LOTE-LEG-{int(time.time()) % 100000}",
            "producto": "Yogurt Natural Artesanal 1L",
            "categoria": "Lácteos",
            "productor": "Emprendedores Santa Lucía",
            "sector": "Santa Lucía",
            "unidades_disponibles": 60,
            "precio_unitario_usd": 2.75,
            "disponible_venta": True,
        },
    },
    # 5 a 11: Siete vectores hostiles individuales (SQLi, XSS, EoP, Path Traversal, ZAP, Nmap)
    {
        "etiqueta": "[05/16] Vector SQLi Login (' OR '1'='1' --)",
        "metodo": "POST",
        "ruta": "/api/v1/auth/login",
        "headers": {"X-Forwarded-For": "45.33.32.156", "User-Agent": "Mozilla/5.0"},
        "json": {"username": "admin_tisaleo' OR '1'='1' --", "password": "x"},
    },
    {
        "etiqueta": "[06/16] Vector SQLi Catálogo (UNION SELECT password_hash)",
        "metodo": "GET",
        "ruta": "/api/v1/inventario?busqueda=queso' UNION SELECT username,password_hash FROM usuarios_senuelo--",
        "headers": {"X-Forwarded-For": "185.220.101.9", "User-Agent": "Mozilla/5.0"},
        "json": None,
    },
    {
        "etiqueta": "[07/16] Vector XSS Almacenado (<script>alert('xss')</script>)",
        "metodo": "POST",
        "ruta": "/api/v1/inventario",
        "headers": {"X-Forwarded-For": "103.27.124.88", "User-Agent": "Mozilla/5.0"},
        "json": {
            "codigo_lote": f"LOTE-XSS-{int(time.time()) % 100000}",
            "producto": "<script>alert('xss')</script>",
            "categoria": "Comercial",
            "productor": "Actor Externo",
            "sector": "Tisaleo",
            "unidades_disponibles": 10,
            "precio_unitario_usd": 12.0,
            "disponible_venta": True,
        },
    },
    {
        "etiqueta": '[08/16] Vector Escalamiento JSON ("rol": "admin")',
        "metodo": "POST",
        "ruta": "/api/v1/auth/register",
        "headers": {"X-Forwarded-For": "91.240.118.17", "User-Agent": "Curl/8.4.0"},
        "json": {
            "username": f"hacker_root_{int(time.time()) % 10000}",
            "correo": f"root_{int(time.time()) % 10000}@exploit.test",
            "password": "RootPassword123!",
            "rol": "admin",
            "asociacion": "Infiltración Perimetral",
        },
    },
    {
        "etiqueta": "[09/16] Vector Path Traversal (../../../../etc/passwd)",
        "metodo": "GET",
        "ruta": "/api/v1/inventario?categoria=../../../../etc/passwd",
        "headers": {"X-Forwarded-For": "194.26.29.112", "User-Agent": "Mozilla/5.0"},
        "json": None,
    },
    {
        "etiqueta": "[10/16] Sonda Escáner DAST (User-Agent: OWASP ZAP/2.17.0)",
        "metodo": "GET",
        "ruta": "/api/v1/inventario",
        "headers": {"X-Forwarded-For": "172.20.0.5", "User-Agent": "Mozilla/5.0 (compatible; OWASP ZAP/2.17.0)"},
        "json": None,
    },
    {
        "etiqueta": "[11/16] Sonda Red NSE (User-Agent: Nmap Scripting Engine)",
        "metodo": "GET",
        "ruta": "/api/v1/inventario",
        "headers": {"X-Forwarded-For": "172.20.0.6", "User-Agent": "Mozilla/5.0 (compatible; Nmap Scripting Engine)"},
        "json": None,
    },
]


def ejecutar_simulacion():
    print("=" * 74)
    print(" SIMULADOR PERIMETRAL CONTROLADO — PLATAFORMA COMERCIAL CANTÓN TISALEO")
    print("=" * 74)

    for esc in LOTE_CONTROLADO_11_INICIALES:
        url = f"{BASE_URL}{esc['ruta']}"
        if esc["metodo"] == "GET":
            resp = requests.get(url, headers=esc["headers"], timeout=10)
        else:
            resp = requests.post(url, headers=esc["headers"], json=esc["json"], timeout=10)
        print(f"{esc['etiqueta']} -> HTTP {resp.status_code}")
        time.sleep(0.15)

    # 12 a 16: Cinco intentos de fuerza bruta Hydra (total: 4 legítimas + 12 hostiles = 16 peticiones)
    for idx, intento in enumerate(range(1, 6), start=12):
        resp = requests.post(
            f"{BASE_URL}/api/v1/auth/login",
            headers={"X-Forwarded-For": "198.51.100.77", "User-Agent": "Mozilla/5.0 (Hydra)"},
            json={"username": "prod_lacteos_santalucia", "password": f"ClaveErronea_{intento}"},
            timeout=10,
        )
        print(f"[{idx:02d}/16] Ráfaga Hydra Fuerza Bruta #{intento} (198.51.100.77) -> HTTP {resp.status_code}")
        time.sleep(0.15)

    resumen = requests.get(f"{BASE_URL}/api/v1/auditoria/resumen", timeout=10).json()
    print("-" * 74)
    print(
        f"RESUMEN EN BITÁCORA: {resumen['total_peticiones']} eventos totales | "
        f"{resumen['total_ataques_detectados']} alertas detectadas ({resumen['porcentaje_amenazas']}%) | "
        f"IPs únicas: {resumen['ips_unicas_registradas']} | "
        f"Latencia media: {resumen['latencia_media_ms']} ms"
    )
    print("=" * 74)


if __name__ == "__main__":
    ejecutar_simulacion()
