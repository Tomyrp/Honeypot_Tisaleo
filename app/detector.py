import re
from collections import defaultdict
from time import time

# Diccionarios en memoria para contar cuántas peticiones hace cada IP por minuto
HISTORIAL_PETICIONES_IP = defaultdict(list)
INTENTOS_LOGIN_IP = defaultdict(int)

# 1. Firmas de Inyección SQL (SQLi) -> STRIDE: Tampering (Manipulación)
PATRONES_SQLI = [
    r"(\bOR\b\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+)",
    r"(--|/\*)",
    r"(\bUNION\b\s+\bSELECT\b)",
    r"(\bDROP\b\s+\bTABLE\b|\bDELETE\b\s+\bFROM\b)",
    r"('|\")\s*(OR|AND)\s*('|\")"
]

# 2. Firmas de Cross-Site Scripting (XSS) -> STRIDE: Tampering
PATRONES_XSS = [
    r"(<script.*?>)",
    r"(javascript:|onerror\s*=|onload\s*=)",
    r"(alert\s*\(|document\.cookie)"
]

# 3. Firmas de Recorrido de Directorios -> STRIDE: Information Disclosure
PATRONES_PATH_TRAVERSAL = [
    r"(\.\./|\.\.\\|%2e%2e%2f)",
    r"(/etc/passwd|win\.ini|\.env|wp-admin|phpmyadmin)"
]

# 4. Firmas de Escalamiento de Privilegios -> STRIDE: Elevation of Privilege
PATRONES_ESCALAMIENTO = [
    r"(\"rol\"\s*:\s*\"admin\"|\"rol\"\s*:\s*\"root\")",
    r"(alg\s*:\s*none|is_admin=true)"
]

# 5. Nombre de herramientas de hacking conocidas en la cabecera User-Agent
HERRAMIENTAS_ESCANEO = ["sqlmap", "nmap", "zaproxy", "owasp", "nikto", "hydra", "burp"]


def analizar_peticion_stride_magerit(ip_origen: str, metodo: str, endpoint: str, query_params: str, user_agent: str, payload: str):
    # A. Contamos cuántas peticiones ha enviado esta misma IP en los últimos 60 segundos
    ahora = time()
    HISTORIAL_PETICIONES_IP[ip_origen] = [t for t in HISTORIAL_PETICIONES_IP[ip_origen] if ahora - t < 60]
    HISTORIAL_PETICIONES_IP[ip_origen].append(ahora)
    frecuencia_minuto = len(HISTORIAL_PETICIONES_IP[ip_origen])

    # Unimos ruta, parámetros y cuerpo del mensaje para buscar código malicioso
    texto_inspeccion = f"{endpoint} {query_params} {payload}".lower()
    ua_lower = (user_agent or "").lower()

    # B. Identificamos qué activo MAGERIT está siendo tocado según la ruta
    if "/auth" in endpoint:
        activo_magerit = "Servicio de Autenticación y Credenciales JWT"
    elif "/inventario" in endpoint:
        activo_magerit = "Catálogo e Inventario Agrícola de Productores"
    else:
        activo_magerit = "API REST Perimetral de Gestión Comercial"

    # C. Regla 1: ¿Contiene Inyección SQL?
    for patron in PATRONES_SQLI:
        if re.search(patron, texto_inspeccion, re.IGNORECASE):
            return {
                "es_ataque": True,
                "tipo_ataque": "Inyección SQL (SQLi)",
                "categoria_stride": "Tampering (Manipulación)",
                "activo_magerit": activo_magerit,
                "nivel_severidad": "CRÍTICO",
                "puntaje_riesgo": 9.4
            }

    # D. Regla 2: ¿Contiene scripts maliciosos XSS?
    for patron in PATRONES_XSS:
        if re.search(patron, texto_inspeccion, re.IGNORECASE):
            return {
                "es_ataque": True,
                "tipo_ataque": "Inyección de Comandos Web (XSS)",
                "categoria_stride": "Tampering (Manipulación)",
                "activo_magerit": activo_magerit,
                "nivel_severidad": "ALTO",
                "puntaje_riesgo": 8.1
            }

    # E. Regla 3: ¿Intenta ponerse rol "admin" o "root"?
    for patron in PATRONES_ESCALAMIENTO:
        if re.search(patron, texto_inspeccion, re.IGNORECASE):
            return {
                "es_ataque": True,
                "tipo_ataque": "Escalamiento de Privilegios / Rol Admin",
                "categoria_stride": "Elevation of Privilege (Elevación de Privilegios)",
                "activo_magerit": activo_magerit,
                "nivel_severidad": "CRÍTICO",
                "puntaje_riesgo": 9.2
            }

    # F. Regla 4: ¿Intenta robar archivos ocultos con ../../etc/passwd?
    for patron in PATRONES_PATH_TRAVERSAL:
        if re.search(patron, texto_inspeccion, re.IGNORECASE):
            return {
                "es_ataque": True,
                "tipo_ataque": "Recorrido de Directorios / Exposición de Archivos",
                "categoria_stride": "Information Disclosure (Divulgación de Información)",
                "activo_magerit": activo_magerit,
                "nivel_severidad": "ALTO",
                "puntaje_riesgo": 7.8
            }

    # G. Regla 5: ¿Está intentando adivinar contraseñas varias veces en /auth/login (Fuerza Bruta)?
    if "/auth/login" in endpoint and metodo.upper() == "POST":
        INTENTOS_LOGIN_IP[ip_origen] += 1
        if INTENTOS_LOGIN_IP[ip_origen] >= 3 or "hydra" in ua_lower or "brute" in ua_lower:
            return {
                "es_ataque": True,
                "tipo_ataque": "Ataque de Fuerza Bruta / Diccionario",
                "categoria_stride": "Spoofing (Suplantación de Identidad)",
                "activo_magerit": "Servicio de Autenticación y Credenciales JWT",
                "nivel_severidad": "ALTO",
                "puntaje_riesgo": 8.5
            }

    # H. Regla 6: ¿Viene desde un escáner como Nmap, OWASP ZAP o SQLMap?
    for herramienta in HERRAMIENTAS_ESCANEO:
        if herramienta in ua_lower:
            return {
                "es_ataque": True,
                "tipo_ataque": f"Escaneo Automatizado ({herramienta.upper()})",
                "categoria_stride": "Information Disclosure (Divulgación de Información)",
                "activo_magerit": activo_magerit,
                "nivel_severidad": "MEDIO",
                "puntaje_riesgo": 6.8
            }

    # I. Regla 7: ¿Envió más de 35 peticiones en un solo minuto (Denegación de Servicio)?
    if frecuencia_minuto > 35:
        return {
            "es_ataque": True,
            "tipo_ataque": "Ráfaga Masiva de Peticiones (DoS)",
            "categoria_stride": "Denial of Service (Denegación de Servicio)",
            "activo_magerit": activo_magerit,
            "nivel_severidad": "ALTO",
            "puntaje_riesgo": 8.0
        }

    # Si no cayó en ninguna regla maliciosa, se registra como tráfico normal
    return {
        "es_ataque": False,
        "tipo_ataque": "Tráfico Legítimo",
        "categoria_stride": "Ninguna (Operación Normal)",
        "activo_magerit": activo_magerit,
        "nivel_severidad": "BAJO",
        "puntaje_riesgo": 1.2
    }