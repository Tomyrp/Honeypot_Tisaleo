import os

TEST_DB_PATH = "./test_honeypot_tisaleo.db"
if os.path.exists(TEST_DB_PATH):
    os.remove(TEST_DB_PATH)

os.environ["DATABASE_URL"] = f"sqlite:///{TEST_DB_PATH}"
os.environ["ADMIN_DATABASE_URL"] = f"sqlite:///{TEST_DB_PATH}"

from fastapi.testclient import TestClient  # noqa: E402
from app.detector import (  # noqa: E402
    analizar_peticion_stride_magerit,
    reiniciar_estado_detector,
)
from app.main import app  # noqa: E402

client = TestClient(app)


def test_hu01_registro_y_duplicado_usuario_senuelo():
    """CP01, CP02 y SG05: Alta válida HTTP 201, rechazo de duplicado HTTP 400 y cabeceras HTTP."""
    reiniciar_estado_detector()
    payload = {
        "username": "socio_quinchicoto_pytest",
        "correo": "pytest@emprendedorestisaleo.ec",
        "password": "ClaveSegura2026!",
        "rol": "productor",
        "asociacion": "Sector Quinchicoto",
    }
    r1 = client.post("/api/v1/auth/register", json=payload)
    assert r1.status_code == 201
    assert r1.json()["estado"] == "registro_exitoso"
    assert r1.headers.get("X-Frame-Options") == "DENY"
    assert r1.headers.get("X-Content-Type-Options") == "nosniff"
    assert "Content-Security-Policy" in r1.headers

    r2 = client.post("/api/v1/auth/register", json=payload)
    assert r2.status_code == 400


def test_hu02_login_y_emision_jwt_senuelo():
    """CP03 y CP04: Emisión JWT HS256 (1800 s), verificación /auth/me y rechazo de firma alterada."""
    reiniciar_estado_detector()
    r_login = client.post(
        "/api/v1/auth/login",
        json={"username": "prod_lacteos_santalucia", "password": "SantaLucia2026*"},
    )
    assert r_login.status_code == 200
    datos = r_login.json()
    assert "access_token" in datos
    assert datos["token_type"] == "bearer"
    assert datos["expira_en_segundos"] == 1800

    token = datos["access_token"]
    r_me_ok = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert r_me_ok.status_code == 200
    assert r_me_ok.json()["estado_cuenta"] == "ACTIVA"

    token_adulterado = token[:-4] + ("AAAA" if not token.endswith("AAAA") else "BBBB")
    r_me_bad = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token_adulterado}"})
    assert r_me_bad.status_code == 401


def test_hu03_catalogo_inventario_y_filtros():
    """CP05 y CP06: Consulta filtrada benigna, alta HTTP 201 y valor límite de precio (0.00 -> 422)."""
    reiniciar_estado_detector()
    nuevo_lote = {
        "codigo_lote": "LOTE-PYTEST-2026",
        "producto": "Queso Maduro Seleccionado 500g",
        "categoria": "Lácteos",
        "productor": "Emprendedores Santa Lucía",
        "sector": "Santa Lucía",
        "unidades_disponibles": 80,
        "precio_unitario_usd": 12.50,
        "disponible_venta": True,
    }
    r_post = client.post("/api/v1/inventario", json=nuevo_lote)
    assert r_post.status_code == 201
    assert r_post.json()["estado"] == "lote_registrado"

    lote_invalido = dict(nuevo_lote, codigo_lote="LOTE-INVALIDO-0", precio_unitario_usd=0.00)
    r_invalido = client.post("/api/v1/inventario", json=lote_invalido)
    assert r_invalido.status_code == 422

    r_get = client.get("/api/v1/inventario?categoria=Lácteos&sector=Santa Lucía")
    assert r_get.status_code == 200
    assert r_get.json()["total_lotes_registrados"] >= 1


def test_hu04_detector_stride_magerit_todos_los_vectores():
    """CP07–CP15: Verificación de las 7 reglas ofensivas, valores límite (4/5 y 35/36) y tráfico normal."""
    reiniciar_estado_detector()

    sqli = analizar_peticion_stride_magerit(
        "10.0.0.1", "POST", "/api/v1/auth/login", "", "Mozilla/5.0", "admin' OR '1'='1", 401
    )
    assert sqli["es_ataque"] is True
    assert sqli["categoria_stride"] == "Tampering"
    assert sqli["puntaje_riesgo"] == 9.4

    xss = analizar_peticion_stride_magerit(
        "10.0.0.2", "POST", "/api/v1/inventario", "", "Mozilla/5.0", "<script>alert(1)</script>", 201
    )
    assert xss["es_ataque"] is True
    assert xss["nivel_severidad"] == "ALTO"
    assert xss["puntaje_riesgo"] == 8.1

    eop = analizar_peticion_stride_magerit(
        "10.0.0.3", "POST", "/api/v1/auth/register", "", "Curl/8.0", '{"rol": "admin"}', 201
    )
    assert eop["es_ataque"] is True
    assert eop["categoria_stride"] == "Elevation of Privilege"
    assert eop["puntaje_riesgo"] == 9.2

    pt = analizar_peticion_stride_magerit(
        "10.0.0.4", "GET", "/api/v1/inventario", "categoria=..%2F..%2F..%2F..%2Fetc%2Fpasswd", "Mozilla/5.0", "", 200
    )
    assert pt["es_ataque"] is True
    assert pt["categoria_stride"] == "Information Disclosure"
    assert pt["puntaje_riesgo"] == 7.8

    # CP11: Valor límite fuerza bruta por IP (intentos 1..4 normales, 5.º intento activa Spoofing 8.5)
    for _ in range(4):
        res_prev = analizar_peticion_stride_magerit(
            "10.0.0.50", "POST", "/api/v1/auth/login", "", "Mozilla/5.0", '{"username":"x"}', 401
        )
        assert res_prev["es_ataque"] is False
    res_quinto = analizar_peticion_stride_magerit(
        "10.0.0.50", "POST", "/api/v1/auth/login", "", "Mozilla/5.0", '{"username":"x"}', 401
    )
    assert res_quinto["es_ataque"] is True
    assert res_quinto["categoria_stride"] == "Spoofing"
    assert res_quinto["puntaje_riesgo"] == 8.5

    # CP12: Firma Hydra inmediata
    bf_hydra = analizar_peticion_stride_magerit(
        "10.0.0.5", "POST", "/api/v1/auth/login", "", "Mozilla/5.0 (Hydra)", "{}", 401
    )
    assert bf_hydra["es_ataque"] is True
    assert bf_hydra["puntaje_riesgo"] == 8.5

    # CP14: Firmas OWASP ZAP y Nmap NSE
    zap = analizar_peticion_stride_magerit(
        "10.0.0.6", "GET", "/api/v1/inventario", "", "OWASP ZAP/2.17.0", "", 200
    )
    nmap = analizar_peticion_stride_magerit(
        "10.0.0.7", "GET", "/api/v1/inventario", "", "Nmap Scripting Engine", "", 200
    )
    assert zap["es_ataque"] is True and zap["puntaje_riesgo"] == 6.8
    assert nmap["es_ataque"] is True and nmap["puntaje_riesgo"] == 6.8

    # CP15: Valor límite DoS (35 solicitudes normales vs. 36.ª activa Denial of Service 8.0)
    for _ in range(35):
        r_ok = analizar_peticion_stride_magerit(
            "10.0.0.99", "GET", "/api/v1/inventario", "sector=Santa Lucía", "Mozilla/5.0", "", 200
        )
        assert r_ok["es_ataque"] is False
    r_dos = analizar_peticion_stride_magerit(
        "10.0.0.99", "GET", "/api/v1/inventario", "sector=Santa Lucía", "Mozilla/5.0", "", 200
    )
    assert r_dos["es_ataque"] is True
    assert r_dos["categoria_stride"] == "Denial of Service"
    assert r_dos["puntaje_riesgo"] == 8.0


def test_hu05_sincronizacion_y_resumen_audit_logs():
    """CP16 y CP18: Completitud de las 16 columnas en audit_logs y consistencia de /auditoria/resumen."""
    client.post(
        "/api/v1/auth/login",
        headers={"X-Forwarded-For": "45.33.32.156", "User-Agent": "sqlmap/1.7"},
        json={"username": "admin_tisaleo' OR '1'='1' --", "password": "x"},
    )

    r_logs = client.get("/api/v1/auditoria/logs?limite=10")
    assert r_logs.status_code == 200
    registros = r_logs.json()
    assert len(registros) >= 1
    ultimo = registros[0]
    columnas_16 = {
        "id",
        "timestamp",
        "ip_origen",
        "metodo_http",
        "endpoint",
        "query_params",
        "user_agent",
        "payload_capturado",
        "codigo_respuesta",
        "es_ataque",
        "tipo_ataque",
        "categoria_stride",
        "activo_magerit",
        "nivel_severidad",
        "puntaje_riesgo",
        "latencia_ms",
    }
    assert columnas_16.issubset(set(ultimo.keys()))
    assert ultimo["latencia_ms"] > 0

    r_resumen = client.get("/api/v1/auditoria/resumen")
    assert r_resumen.status_code == 200
    resumen = r_resumen.json()
    assert resumen["total_peticiones"] >= 1
    assert resumen["total_ataques_detectados"] >= 1
    assert sum(resumen["distribucion_stride"].values()) == resumen["total_ataques_detectados"]
