import os
os.environ["DATABASE_URL"] = "sqlite:///./test_honeypot_tisaleo.db"

from fastapi.testclient import TestClient
from app.main import app
from app.detector import analizar_peticion_stride_magerit

client = TestClient(app)


def test_hu01_registro_y_duplicado_usuario_senuelo():
    """Prueba H.U.01: Registro de productor señuelo y control de duplicados."""
    payload = {
        "username": "productor_prueba_pytest",
        "correo": "pytest@productorestisaleo.ec",
        "password": "ClavePytest2026!",
        "rol": "productor_tisaleo",
        "asociacion": "Asociación Agropecuaria Cantón Tisaleo"
    }
    r1 = client.post("/api/v1/auth/register", json=payload)
    assert r1.status_code == 200
    assert r1.json()["estado"] in ["registro_exitoso", "registrado"]

    # Segundo intento valida rama de usuario ya existente
    r2 = client.post("/api/v1/auth/register", json=payload)
    assert r2.status_code == 200
    assert r2.json()["estado"] == "registrado"


def test_hu02_login_y_emision_jwt_senuelo():
    """Prueba H.U.02: Autenticación señuelo, emisión de token JWT HS256 y validación /me."""
    r_login = client.post("/api/v1/auth/login", json={
        "username": "prod_mora_alobamba",
        "password": "MoraCastilla2026*"
    })
    assert r_login.status_code == 200
    datos = r_login.json()
    assert "access_token" in datos
    assert datos["token_type"] == "bearer"
    assert datos["expira_en_segundos"] == 2700

    r_me = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {datos['access_token']}"})
    assert r_me.status_code == 200
    assert r_me.json()["estado_cuenta"] == "ACTIVA"


def test_hu03_catalogo_inventario_y_filtros():
    """Prueba H.U.03: Creación y consulta filtrada de lotes agrícolas de Mora y Fresa."""
    nuevo_lote = {
        "codigo_lote": "LOTE-PYTEST-2026",
        "producto": "Mora de Castilla Seleccionada",
        "variedad": "Castilla Sin Espina",
        "productor": "Finca San Isidro - Tisaleo",
        "sector": "Alobamba - Tisaleo",
        "cantidad_gavetas": 90,
        "precio_unitario_usd": 14.0,
        "calidad_exportacion": True
    }
    r_post = client.post("/api/v1/inventario", json=nuevo_lote)
    assert r_post.status_code == 200
    assert r_post.json()["estado"] == "lote_registrado"

    r_get = client.get("/api/v1/inventario?sector=Alobamba&variedad=Castilla")
    assert r_get.status_code == 200
    assert r_get.json()["total_lotes_registrados"] >= 1


def test_hu04_detector_stride_magerit_todos_los_vectores():
    """Prueba H.U.04: Verificación de las 7 reglas del motor STRIDE y valoración MAGERIT."""
    # 1. Inyección SQL (SQLi) -> Tampering (9.4 Crítico)
    sqli = analizar_peticion_stride_magerit("10.0.0.1", "POST", "/api/v1/auth/login", "", "Mozilla", "admin' OR '1'='1")
    assert sqli["es_ataque"] is True
    assert "Tampering" in sqli["categoria_stride"]
    assert sqli["puntaje_riesgo"] == 9.4

    # 2. Cross-Site Scripting (XSS) -> Tampering (8.1 Alto)
    xss = analizar_peticion_stride_magerit("10.0.0.2", "POST", "/api/v1/inventario", "", "Mozilla", "<script>alert(1)</script>")
    assert xss["es_ataque"] is True
    assert xss["nivel_severidad"] == "ALTO"

    # 3. Escalamiento de Privilegios -> Elevation of Privilege (9.2 Crítico)
    eop = analizar_peticion_stride_magerit("10.0.0.3", "POST", "/api/v1/auth/register", "", "Curl", '{"rol": "admin"}')
    assert eop["es_ataque"] is True
    assert "Elevation" in eop["categoria_stride"]

    # 4. Path Traversal -> Information Disclosure (7.8 Alto)
    pt = analizar_peticion_stride_magerit("10.0.0.4", "GET", "/api/v1/inventario", "sector=../../etc/passwd", "Mozilla", "")
    assert pt["es_ataque"] is True
    assert "Information Disclosure" in pt["categoria_stride"]

    # 5. Fuerza Bruta -> Spoofing (8.5 Alto)
    bf = analizar_peticion_stride_magerit("10.0.0.5", "POST", "/api/v1/auth/login", "", "Hydra v9.4", "{}")
    assert bf["es_ataque"] is True
    assert "Spoofing" in bf["categoria_stride"]

    # 6. Escáner Automatizado (OWASP ZAP / Nmap) -> Information Disclosure (6.8 Medio)
    zap = analizar_peticion_stride_magerit("10.0.0.6", "GET", "/api/v1/other", "", "OWASP ZAP/2.14", "")
    assert zap["es_ataque"] is True
    assert zap["puntaje_riesgo"] == 6.8

    # 7. Tráfico Legítimo -> Bajo (1.2)
    leg = analizar_peticion_stride_magerit("10.0.0.7", "GET", "/api/v1/inventario", "sector=Tisaleo", "Mozilla/5.0", "")
    assert leg["es_ataque"] is False
    assert leg["puntaje_riesgo"] == 1.2


def test_hu05_sincronizacion_y_resumen_audit_logs():
    """Prueba H.U.05: Persistencia forense en audit_logs y cálculo de métricas STRIDE/MAGERIT."""
    # Enviamos un ataque SQLi real por HTTP para que el Middleware lo guarde en audit_logs
    client.post(
        "/api/v1/auth/login",
        headers={"X-Forwarded-For": "45.133.1.99", "User-Agent": "sqlmap/1.7"},
        json={"username": "admin' OR '1'='1' --", "password": "x"}
    )

    r_logs = client.get("/api/v1/auditoria/logs?limite=10")
    assert r_logs.status_code == 200
    assert len(r_logs.json()) >= 1

    r_resumen = client.get("/api/v1/auditoria/resumen")
    assert r_resumen.status_code == 200
    resumen = r_resumen.json()
    assert resumen["total_peticiones_interceptadas"] >= 1
    assert resumen["total_amenazas_detectadas"] >= 1
    assert "distribucion_stride" in resumen