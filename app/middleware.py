import time
from datetime import datetime
from fastapi import Request
from app.database import SessionLocal
from app.models import RegistroAuditoriaHoneypot
from app.detector import analizar_peticion_stride_magerit

async def middleware_intercepcion_honeypot(request: Request, call_next):
    """Intercepta toda petición HTTP, la evalúa con STRIDE/MAGERIT y la guarda en audit_logs."""
    inicio = time.perf_counter()

    # 1. Leemos el cuerpo (payload) enviado por el cliente o atacante
    body_bytes = await request.body()
    payload_str = body_bytes.decode("utf-8", errors="ignore") if body_bytes else ""

    async def receive():
        return {"type": "http.request", "body": body_bytes}
    request._receive = receive

    # 2. Extraemos metadatos de red de la petición
    ip_cliente = request.headers.get("X-Forwarded-For", request.client.host if request.client else "127.0.0.1")
    user_agent = request.headers.get("User-Agent", "Desconocido")
    endpoint = request.url.path
    query_params = str(request.query_params)

    # 3. Dejamos que la petición llegue a la ruta señuelo y medimos la latencia en ms
    response = await call_next(request)
    latencia_ms = round((time.perf_counter() - inicio) * 1000, 2)

    # 4. Clasificamos con STRIDE + MAGERIT y guardamos en la tabla audit_logs
    if not endpoint.startswith("/docs") and not endpoint.startswith("/openapi.json") and not endpoint.startswith("/api/v1/auditoria"):
        analisis = analizar_peticion_stride_magerit(
            ip_origen=ip_cliente,
            metodo=request.method,
            endpoint=endpoint,
            query_params=query_params,
            user_agent=user_agent,
            payload=payload_str
        )
        db = SessionLocal()
        try:
            db.add(RegistroAuditoriaHoneypot(
                timestamp=datetime.utcnow(),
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
                latencia_ms=latencia_ms
            ))
            db.commit()
        finally:
            db.close()

    return response