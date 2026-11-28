import hashlib
from datetime import datetime, timedelta
from typing import Optional

from fastapi import APIRouter, Depends, Header
from sqlalchemy.orm import Session
from sqlalchemy import func
from jose import jwt

from app.database import get_db
from app.models import UsuarioSenuelo, ProductoInventarioSenuelo, RegistroAuditoriaHoneypot
from app.schemas import LoginRequest, RegisterUserRequest, ProductoCreateRequest

# Clave secreta para firmar los tokens JWT falsos (señuelo)
SECRET_KEY_SENUELO = "clave_secreta_honeypot_productores_tisaleo_2026_espe"
ALGORITHM = "HS256"

router = APIRouter()

# =====================================================================
# SPRINT 01: RUTAS SEÑUELO DE AUTENTICACIÓN (Figuras 8, 9 y 10)
# =====================================================================
@router.post("/api/v1/auth/register", tags=["Sprint 01 - Autenticación Señuelo"])
def registrar_usuario_senuelo(datos: RegisterUserRequest, db: Session = Depends(get_db)):
    existente = db.query(UsuarioSenuelo).filter(UsuarioSenuelo.username == datos.username).first()
    if existente:
        return {"estado": "registrado", "mensaje": f"El usuario {datos.username} ya consta en el padrón."}

    nuevo = UsuarioSenuelo(
        username=datos.username,
        correo=datos.correo,
        password_hash=hashlib.sha256(datos.password.encode()).hexdigest(),
        rol=datos.rol or "productor_tisaleo",
        asociacion=datos.asociacion or "Asociación Agropecuaria Tisaleo"
    )
    db.add(nuevo)
    db.commit()
    db.refresh(nuevo)
    return {
        "estado": "registro_exitoso",
        "mensaje": "Productor registrado correctamente en el sistema comercial.",
        "usuario": {"id": nuevo.id, "username": nuevo.username, "rol": nuevo.rol, "asociacion": nuevo.asociacion}
    }


@router.post("/api/v1/auth/login", tags=["Sprint 01 - Autenticación Señuelo"])
def login_senuelo(credenciales: LoginRequest, db: Session = Depends(get_db)):
    usuario = db.query(UsuarioSenuelo).filter(UsuarioSenuelo.username == credenciales.username).first()

    # Generamos siempre un token JWT señuelo para engañar y rastrear al atacante
    token_falso = jwt.encode(
        {
            "sub": credenciales.username,
            "rol": usuario.rol if usuario else "productor_monitoreado",
            "ambito": "honeypot_tisaleo_aislado",
            "exp": datetime.utcnow() + timedelta(minutes=45)
        },
        SECRET_KEY_SENUELO,
        algorithm=ALGORITHM
    )
    return {
        "access_token": token_falso,
        "token_type": "bearer",
        "expira_en_segundos": 2700,
        "usuario": credenciales.username,
        "mensaje": "Autenticación procesada en la Plataforma Comercial de Productores de Tisaleo."
    }


@router.get("/api/v1/auth/me", tags=["Sprint 01 - Autenticación Señuelo"])
def verificar_perfil_senuelo(authorization: Optional[str] = Header(default="Bearer token_senuelo_activo")):
    return {
        "usuario": "prod_mora_alobamba",
        "rol": "productor_verificado",
        "centro_acopio": "Centro de Acopio Mayorista Tisaleo",
        "token_recibido": authorization,
        "estado_cuenta": "ACTIVA"
    }


# =====================================================================
# SPRINT 02: RUTAS SEÑUELO DE INVENTARIO Y AUDITORÍA (Figuras 13 y 14)
# =====================================================================
@router.get("/api/v1/inventario", tags=["Sprint 02 - Inventario y Auditoría"])
def consultar_inventario_senuelo(sector: Optional[str] = None, variedad: Optional[str] = None, db: Session = Depends(get_db)):
    consulta = db.query(ProductoInventarioSenuelo)
    if sector:
        consulta = consulta.filter(ProductoInventarioSenuelo.sector.ilike(f"%{sector}%"))
    if variedad:
        consulta = consulta.filter(ProductoInventarioSenuelo.variedad.ilike(f"%{variedad}%"))
    lotes = consulta.all()
    return {
        "canton": "Tisaleo - Provincia de Tungurahua",
        "total_lotes_registrados": len(lotes),
        "catalogo_inventario": lotes
    }


@router.post("/api/v1/inventario", tags=["Sprint 02 - Inventario y Auditoría"])
def registrar_lote_senuelo(lote: ProductoCreateRequest, db: Session = Depends(get_db)):
    existente = db.query(ProductoInventarioSenuelo).filter(ProductoInventarioSenuelo.codigo_lote == lote.codigo_lote).first()
    if not existente:
        nuevo = ProductoInventarioSenuelo(**lote.model_dump())
        db.add(nuevo)
        db.commit()
    return {
        "estado": "lote_registrado",
        "mensaje": "Lote agrícola registrado en el catálogo comercial de Tisaleo.",
        "codigo_lote": lote.codigo_lote
    }


@router.get("/api/v1/auditoria/logs", tags=["Sprint 02 - Inventario y Auditoría"])
def listar_bitacoras(limite: int = 50, db: Session = Depends(get_db)):
    return db.query(RegistroAuditoriaHoneypot).order_by(RegistroAuditoriaHoneypot.id.desc()).limit(limite).all()


# =====================================================================
# SPRINT 03: MÉTRICAS CONSOLIDADAS STRIDE Y MAGERIT
# =====================================================================
@router.get("/api/v1/auditoria/resumen", tags=["Sprint 03 - Métricas STRIDE y MAGERIT"])
def resumen_metricas(db: Session = Depends(get_db)):
    total = db.query(func.count(RegistroAuditoriaHoneypot.id)).scalar() or 0
    ataques = db.query(func.count(RegistroAuditoriaHoneypot.id)).filter(RegistroAuditoriaHoneypot.es_ataque.is_(True)).scalar() or 0
    ips = db.query(func.count(func.distinct(RegistroAuditoriaHoneypot.ip_origen))).scalar() or 0
    riesgo = db.query(func.avg(RegistroAuditoriaHoneypot.puntaje_riesgo)).filter(RegistroAuditoriaHoneypot.es_ataque.is_(True)).scalar() or 1.2
    por_stride = db.query(RegistroAuditoriaHoneypot.categoria_stride, func.count(RegistroAuditoriaHoneypot.id)).filter(RegistroAuditoriaHoneypot.es_ataque.is_(True)).group_by(RegistroAuditoriaHoneypot.categoria_stride).all()
    return {
        "sistema": "Honeypot Perimetral - Productores del Cantón Tisaleo",
        "total_peticiones_interceptadas": total,
        "total_amenazas_detectadas": ataques,
        "tasa_deteccion_porcentaje": round((ataques / total * 100), 2) if total > 0 else 0.0,
        "direcciones_ip_unicas": ips,
        "riesgo_promedio_magerit": round(float(riesgo), 2),
        "distribucion_stride": {cat: cant for cat, cant in por_stride}
    }