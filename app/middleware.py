import time
from datetime import datetime, timezone
from fastapi import Request
from app.database import SessionLocal
from app.detector import analizar_peticion_stride_magerit
from app.models import RegistroAuditoriaHoneypot

CABECERAS_SEGURIDAD_SG05_API = {
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
        "connect-src 'self'; object-src 'none'; base-uri 'none'; "
        "frame-ancestors 'none'; form-action 'none'"
    ),
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
    "Cross-Origin-Embedder-Policy": "require-corp",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cache-Control": "no-store",
}

CABECERAS_SWAGGER_DOCS = {
    "Content-Security-Policy": (
        "default-src 'self' https://cdn.jsdelivr.net https://fastapi.tiangolo.com; "
        "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
        "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
        "img-src 'self' data: https://fastapi.tiangolo.com; "
        "object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'"
    ),
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
}


async def middleware_intercepcion_honeypot(request: Request, call_next):
    """Intercepta peticiones HTTP, inyecta cabeceras SG05 y registra evidencia UTC en audit_logs."""
    inicio = time.perf_counter()

    body_bytes = await request.body()
    payload_str = body_bytes.decode("utf-8", errors="ignore") if body_bytes else ""

    async def receive():
        return {"type": "http.request", "body": body_bytes}

    request._receive = receive

    ip_cliente = request.headers.get("X-Forwarded-For", request.client.host if request.client else "127.0.0.1")
    user_agent = request.headers.get("User-Agent", "Desconocido")
    endpoint = request.url.path
    query_params = str(request.query_params)

    response = await call_next(request)

    cabeceras = CABECERAS_SWAGGER_DOCS if endpoint.startswith("/docs") else CABECERAS_SEGURIDAD_SG05_API
    for clave, valor in cabeceras.items():
        response.headers[clave] = valor

    latencia_ms = round((time.perf_counter() - inicio) * 1000, 2)

    if not endpoint.startswith("/api/v1/auditoria"):
        analisis = analizar_peticion_stride_magerit(
            ip_origen=ip_cliente,
            metodo=request.method,
            endpoint=endpoint,
            query_params=query_params,
            user_agent=user_agent,
            payload=payload_str,
            codigo_respuesta=response.status_code,
        )
        db = SessionLocal()
        try:
            db.add(
                RegistroAuditoriaHoneypot(
                    timestamp=datetime.now(timezone.utc).replace(tzinfo=None),
                    ip_origen=ip_cliente,
                    metodo_http=request.method,
                    endpoint=endpoint,
                    query_params=query_params,
                    user_agent=user_agent[:490],
                    payload_capturado=payload_str[:2000],
                    codigo_respuesta=response.status_code,
                    es_ataque=analisis["es_ataque"],
                    tipo_ataque=analisis["tipo_ataque"],
                    categoria_stride=analisis["categoria_stride"],
                    activo_magerit=analisis["activo_magerit"],
                    nivel_severidad=analisis["nivel_severidad"],
                    puntaje_riesgo=analisis["puntaje_riesgo"],
                    latencia_ms=max(latencia_ms, 0.05),
                )
            )
            db.commit()
        finally:
            db.close()

    return response
