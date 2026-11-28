from fastapi import FastAPI
from app.seed import inicializar_datos_semilla
from app.middleware import middleware_intercepcion_honeypot
from app.routers import router

app = FastAPI(
    title="API Comercial de Productores Agropecuarios del Cantón Tisaleo (Honeypot)",
    description="Microservicio señuelo de baja interacción con análisis STRIDE y MAGERIT",
    version="1.0.0"
)

# 1. Inicializamos las tablas y los datos semilla sintéticos (Cumplimiento LOPDP)
inicializar_datos_semilla()

# 2. Conectamos el Middleware Interceptor STRIDE + MAGERIT
app.middleware("http")(middleware_intercepcion_honeypot)

# 3. Conectamos las rutas señuelo de los Sprints 01, 02 y 03
app.include_router(router)