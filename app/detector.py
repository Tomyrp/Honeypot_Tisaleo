import re
from collections import defaultdict
from time import time
from urllib.parse import unquote_plus

HISTORIAL_PETICIONES_IP = defaultdict(list)
INTENTOS_FALLIDOS_LOGIN_IP = defaultdict(list)

PATRONES_SQLI = [
    r"(\bOR\b\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+)",
    r"(--|/\*)",
    r"(\bUNION\b\s+\bSELECT\b)",
    r"(\bDROP\b\s+\bTABLE\b|\bDELETE\b\s+\bFROM\b)",
    r"('|\")\s*(OR|AND)\s*('|\")",
]

PATRONES_XSS = [
    r"(<script[^>]*>)",
    r"(javascript:|onerror\s*=|onload\s*=)",
    r"(alert\s*\(|document\.cookie)",
]

PATRONES_PATH_TRAVERSAL = [
    r"(\.\./|\.\.\\|%2e%2e%2f)",
    r"(/etc/passwd|win\.ini|\.env|wp-admin|phpmyadmin)",
]

PATRONES_ESCALAMIENTO = [
    r"(\"rol\"\s*:\s*\"admin\"|\"rol\"\s*:\s*\"root\")",
    r"(alg\s*:\s*none|is_admin=true)",
]

HERRAMIENTAS_ESCANEO = ["sqlmap", "nmap", "zaproxy", "owasp", "zap", "nikto", "burp"]


def reiniciar_estado_detector():
    """Limpia ventanas en memoria para pruebas deterministas."""
    HISTORIAL_PETICIONES_IP.clear()
    INTENTOS_FALLIDOS_LOGIN_IP.clear()


def _coincide_alguno(patrones: list, texto: str) -> bool:
    return any(re.search(p, texto, re.IGNORECASE) for p in patrones)


def _determinar_activo_magerit(endpoint: str) -> str:
    if "/auth" in endpoint:
        return "Servicio de Autenticación y Emisión JWT (A01)"
    if "/inventario" in endpoint:
        return "Catálogo e Inventario Comercial (A02)"
    return "API REST Perimetral de Gestión Comercial (A04)"


def _construir_resultado(es_ataque: bool, tipo: str, stride: str, activo: str, severidad: str, puntaje: float) -> dict:
    return {
        "es_ataque": es_ataque,
        "tipo_ataque": tipo,
        "categoria_stride": stride,
        "activo_magerit": activo,
        "nivel_severidad": severidad,
        "puntaje_riesgo": puntaje,
    }


def _supera_umbral_fuerza_bruta(ip_origen: str, metodo: str, endpoint: str, codigo_respuesta: int, ahora: float) -> bool:
    """RG-05: registra los intentos fallidos de login por IP y detecta 5 o más en 60 s."""
    if "/auth/login" not in endpoint or metodo.upper() != "POST":
        return False
    if codigo_respuesta == 200:
        INTENTOS_FALLIDOS_LOGIN_IP[ip_origen].clear()
        return False
    if codigo_respuesta != 401:
        return False
    INTENTOS_FALLIDOS_LOGIN_IP[ip_origen] = [t for t in INTENTOS_FALLIDOS_LOGIN_IP[ip_origen] if ahora - t < 60]
    INTENTOS_FALLIDOS_LOGIN_IP[ip_origen].append(ahora)
    return len(INTENTOS_FALLIDOS_LOGIN_IP[ip_origen]) >= 5


def analizar_peticion_stride_magerit(
    ip_origen: str,
    metodo: str,
    endpoint: str,
    query_params: str,
    user_agent: str,
    payload: str,
    codigo_respuesta: int = 200,
) -> dict:
    ahora = time()
    HISTORIAL_PETICIONES_IP[ip_origen] = [t for t in HISTORIAL_PETICIONES_IP[ip_origen] if ahora - t < 60]
    HISTORIAL_PETICIONES_IP[ip_origen].append(ahora)
    frecuencia_minuto = len(HISTORIAL_PETICIONES_IP[ip_origen])

    texto_inspeccion = unquote_plus(f"{endpoint} {query_params} {payload}")
    ua_lower = (user_agent or "").lower()
    activo = _determinar_activo_magerit(endpoint)

    # RG-01: Inyección SQL (SQLi) -> Tampering (9.4 Crítico)
    if _coincide_alguno(PATRONES_SQLI, texto_inspeccion):
        return _construir_resultado(True, "Inyección SQL (SQLi)", "Tampering", activo, "CRÍTICO", 9.4)

    # RG-02: Cross-Site Scripting (XSS) -> Tampering (8.1 Alto)
    if _coincide_alguno(PATRONES_XSS, texto_inspeccion):
        return _construir_resultado(True, "Cross-Site Scripting (XSS)", "Tampering", activo, "ALTO", 8.1)

    # RG-03: Escalamiento de Privilegios JSON -> Elevation of Privilege (9.2 Crítico)
    if _coincide_alguno(PATRONES_ESCALAMIENTO, texto_inspeccion):
        return _construir_resultado(
            True, "Escalamiento de Privilegios", "Elevation of Privilege", activo, "CRÍTICO", 9.2
        )

    # RG-04: Path Traversal -> Information Disclosure (7.8 Alto)
    if _coincide_alguno(PATRONES_PATH_TRAVERSAL, texto_inspeccion):
        return _construir_resultado(True, "Path Traversal", "Information Disclosure", activo, "ALTO", 7.8)

    # RG-05: Fuerza Bruta Credenciales (firma Hydra o >= 5 intentos fallidos en 60s) -> Spoofing (8.5 Alto)
    if "hydra" in ua_lower or "brute" in ua_lower:
        return _construir_resultado(
            True,
            "Fuerza Bruta Credenciales",
            "Spoofing",
            "Servicio de Autenticación y Emisión JWT (A01)",
            "ALTO",
            8.5,
        )

    if _supera_umbral_fuerza_bruta(ip_origen, metodo, endpoint, codigo_respuesta, ahora):
        return _construir_resultado(
            True,
            "Fuerza Bruta Credenciales",
            "Spoofing",
            "Servicio de Autenticación y Emisión JWT (A01)",
            "ALTO",
            8.5,
        )

    # RG-06: Escáneres Automatizados (OWASP ZAP, Nmap NSE, Nikto, sqlmap) -> Information Disclosure (6.8 Medio)
    for herramienta in HERRAMIENTAS_ESCANEO:
        if herramienta in ua_lower:
            return _construir_resultado(
                True, "Escaneo Automatizado", "Information Disclosure", activo, "MEDIO", 6.8
            )

    # RG-07: Ráfaga Volumétrica (> 35 peticiones/minuto por IP) -> Denial of Service (8.0 Alto)
    if frecuencia_minuto > 35:
        return _construir_resultado(
            True, "Ráfaga Anómala HTTP (DoS)", "Denial of Service", activo, "ALTO", 8.0
        )

    # RG-08: Tráfico Normal -> Operación Normal (1.2 Bajo)
    return _construir_resultado(False, "Tráfico Normal", "Ninguna (Operación Normal)", activo, "BAJO", 1.2)
