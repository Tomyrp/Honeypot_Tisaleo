import os

from fastapi import FastAPI
from app.middleware import middleware_intercepcion_honeypot
from app.routers import router
from app.seed import inicializar_datos_semilla

# /docs y /openapi.json solo se habilitan en desarrollo (HONEYPOT_DOCS=1):
# en operación revelarían que el servicio es un señuelo.
DOCS_HABILITADA = os.getenv("HONEYPOT_DOCS") == "1"

app = FastAPI(
    title="API de Gestión Comercial de Productores del Cantón Tisaleo (Honeypot)",
    description="Microservicio señuelo de baja interacción con análisis STRIDE y gestión de riesgos MAGERIT v3.0",
    version="1.0.0",
    docs_url="/docs" if DOCS_HABILITADA else None,
    redoc_url=None,
    openapi_url="/openapi.json" if DOCS_HABILITADA else None,
)

inicializar_datos_semilla()
app.middleware("http")(middleware_intercepcion_honeypot)
app.include_router(router)
