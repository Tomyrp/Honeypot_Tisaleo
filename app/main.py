from fastapi import FastAPI
from app.middleware import middleware_intercepcion_honeypot
from app.routers import router
from app.seed import inicializar_datos_semilla

app = FastAPI(
    title="API de Gestión Comercial de Productores del Cantón Tisaleo (Honeypot)",
    description="Microservicio señuelo de baja interacción con análisis STRIDE y gestión de riesgos MAGERIT v3.0",
    version="1.0.0",
)

inicializar_datos_semilla()
app.middleware("http")(middleware_intercepcion_honeypot)
app.include_router(router)
