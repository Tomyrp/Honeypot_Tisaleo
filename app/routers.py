import hashlib
import os
import secrets
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, Header, HTTPException, status
from fastapi.responses import JSONResponse
from jose import JWTError, jwt
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import ProductoInventarioSenuelo, RegistroAuditoriaHoneypot, UsuarioSenuelo
from app.schemas import LoginRequest, ProductoCreateRequest, RegisterUserRequest

# Secreto de firma del testigo señuelo: se toma de la variable de entorno o, si no existe,
# se genera aleatoriamente en cada arranque (no se almacenan secretos en el código fuente).
JWT_SECRET_SENUELO = os.getenv("HONEYPOT_JWT_SECRET") or secrets.token_urlsafe(48)
ALGORITHM = "HS256"
EXPIRACION_JWT_SEGUNDOS = 1800

router = APIRouter()


@router.get("/", tags=["Estado Perimetral"])
def raiz_servicio_senuelo():
    return {
        "servicio": "Plataforma de Gestión Comercial de Productores del Cantón Tisaleo",
        "version": "1.0.0",
        "estado": "operativo",
    }


@router.post(
    "/api/v1/auth/register",
    status_code=status.HTTP_201_CREATED,
    tags=["Autenticación Señuelo"],
)
def registrar_usuario_senuelo(datos: RegisterUserRequest, db: Session = Depends(get_db)):
    existente = db.query(UsuarioSenuelo).filter(UsuarioSenuelo.username == datos.username).first()
    if existente:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"El usuario '{datos.username}' ya consta registrado en el padrón.",
        )

    sector_asociacion = datos.asociacion_sector or datos.asociacion or "Asociación de Emprendedores de Tisaleo"
    correo = datos.correo or f"{datos.username}@emprendedorestisaleo.ec"

    nuevo = UsuarioSenuelo(
        username=datos.username,
        correo=correo,
        password_hash=hashlib.sha256(datos.password.encode()).hexdigest(),
        rol=datos.rol or "productor",
        asociacion=sector_asociacion,
    )
    db.add(nuevo)
    db.commit()
    db.refresh(nuevo)
    return {
        "estado": "registro_exitoso",
        "mensaje": "Socio productor registrado en el sistema comercial.",
        "usuario": {
            "id": nuevo.id,
            "username": nuevo.username,
            "rol": nuevo.rol,
            "asociacion": nuevo.asociacion,
        },
    }


@router.post("/api/v1/auth/login", tags=["Autenticación Señuelo"])
def login_senuelo(credenciales: LoginRequest, db: Session = Depends(get_db)):
    usuario = db.query(UsuarioSenuelo).filter(UsuarioSenuelo.username == credenciales.username).first()
    hash_enviado = hashlib.sha256(credenciales.password.encode()).hexdigest()

    if not usuario or usuario.password_hash != hash_enviado:
        return JSONResponse(
            status_code=status.HTTP_401_UNAUTHORIZED,
            content={"detail": "Credenciales inválidas para la plataforma comercial."},
        )

    expira = datetime.now(timezone.utc) + timedelta(seconds=EXPIRACION_JWT_SEGUNDOS)
    token_senuelo = jwt.encode(
        {
            "sub": usuario.username,
            "rol": usuario.rol,
            "ambito": "honeypot_tisaleo_aislado",
            "exp": expira,
        },
        JWT_SECRET_SENUELO,
        algorithm=ALGORITHM,
    )
    return {
        "access_token": token_senuelo,
        "token_type": "bearer",
        "expira_en_segundos": EXPIRACION_JWT_SEGUNDOS,
        "usuario": usuario.username,
        "rol": usuario.rol,
    }


@router.get("/api/v1/auth/me", tags=["Autenticación Señuelo"])
def verificar_perfil_senuelo(authorization: Optional[str] = Header(default=None)):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Cabecera Authorization Bearer requerida.",
        )

    token = authorization.split(" ", 1)[1].strip()
    try:
        payload = jwt.decode(token, JWT_SECRET_SENUELO, algorithms=[ALGORITHM])
    except JWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Firma de testigo JWT inválida o expirada.",
        ) from exc

    return {
        "usuario": payload.get("sub"),
        "rol": payload.get("rol", "productor"),
        "centro_comercial": "Asociación de Emprendedores de Tisaleo",
        "estado_cuenta": "ACTIVA",
    }


@router.get("/api/v1/inventario", tags=["Catálogo e Inventario Señuelo"])
def consultar_inventario_senuelo(
    categoria: Optional[str] = None,
    sector: Optional[str] = None,
    busqueda: Optional[str] = None,
    db: Session = Depends(get_db),
):
    consulta = db.query(ProductoInventarioSenuelo)
    if categoria:
        consulta = consulta.filter(ProductoInventarioSenuelo.categoria.ilike(f"%{categoria}%"))
    if sector:
        consulta = consulta.filter(ProductoInventarioSenuelo.sector.ilike(f"%{sector}%"))
    if busqueda:
        consulta = consulta.filter(ProductoInventarioSenuelo.producto.ilike(f"%{busqueda}%"))
    lotes = consulta.all()
    return {
        "canton": "Tisaleo - Provincia de Tungurahua",
        "total_lotes_registrados": len(lotes),
        "catalogo_inventario": lotes,
    }


@router.post(
    "/api/v1/inventario",
    status_code=status.HTTP_201_CREATED,
    tags=["Catálogo e Inventario Señuelo"],
)
def registrar_lote_senuelo(lote: ProductoCreateRequest, db: Session = Depends(get_db)):
    precio = lote.precio_unitario_usd if lote.precio_unitario_usd is not None else lote.precio_usd
    if precio is None or precio <= 0:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="El precio unitario debe ser mayor que cero.",
        )

    unidades = lote.unidades_disponibles or lote.cantidad_gavetas or 10
    categoria = lote.categoria or lote.variedad or "Comercial"

    existente = (
        db.query(ProductoInventarioSenuelo)
        .filter(ProductoInventarioSenuelo.codigo_lote == lote.codigo_lote)
        .first()
    )
    if not existente:
        nuevo = ProductoInventarioSenuelo(
            codigo_lote=lote.codigo_lote,
            producto=lote.producto,
            categoria=categoria,
            productor=lote.productor or "Asociación de Emprendedores de Tisaleo",
            sector=lote.sector,
            unidades_disponibles=unidades,
            precio_unitario_usd=precio,
            disponible_venta=lote.disponible_venta,
        )
        db.add(nuevo)
        db.commit()
    return {
        "estado": "lote_registrado",
        "mensaje": "Registro comercial almacenado en el catálogo aislado de Tisaleo.",
        "codigo_lote": lote.codigo_lote,
    }


@router.get("/api/v1/auditoria/logs", tags=["Auditoría y Métricas"])
def listar_bitacoras(limite: int = 50, db: Session = Depends(get_db)):
    return (
        db.query(RegistroAuditoriaHoneypot)
        .order_by(RegistroAuditoriaHoneypot.id.desc())
        .limit(limite)
        .all()
    )


@router.get("/api/v1/auditoria/resumen", tags=["Auditoría y Métricas"])
def resumen_metricas(db: Session = Depends(get_db)):
    total = db.query(func.count(RegistroAuditoriaHoneypot.id)).scalar() or 0
    ataques = (
        db.query(func.count(RegistroAuditoriaHoneypot.id))
        .filter(RegistroAuditoriaHoneypot.es_ataque.is_(True))
        .scalar()
        or 0
    )
    ips = db.query(func.count(func.distinct(RegistroAuditoriaHoneypot.ip_origen))).scalar() or 0
    riesgo = (
        db.query(func.avg(RegistroAuditoriaHoneypot.puntaje_riesgo))
        .filter(RegistroAuditoriaHoneypot.es_ataque.is_(True))
        .scalar()
        or 1.2
    )
    latencia = db.query(func.avg(RegistroAuditoriaHoneypot.latencia_ms)).scalar() or 0.0
    por_stride = (
        db.query(RegistroAuditoriaHoneypot.categoria_stride, func.count(RegistroAuditoriaHoneypot.id))
        .filter(RegistroAuditoriaHoneypot.es_ataque.is_(True))
        .group_by(RegistroAuditoriaHoneypot.categoria_stride)
        .all()
    )
    porcentaje = round((ataques / total * 100), 2) if total > 0 else 0.0
    return {
        "sistema": "Honeypot Perimetral - Asociación de Emprendedores de Tisaleo",
        "total_peticiones": total,
        "total_ataques_detectados": ataques,
        "porcentaje_amenazas": porcentaje,
        "ips_unicas_registradas": ips,
        "latencia_media_ms": round(float(latencia), 2),
        "riesgo_promedio_magerit": round(float(riesgo), 2),
        "distribucion_stride": {cat: cant for cat, cant in por_stride},
        "total_peticiones_interceptadas": total,
        "total_amenazas_detectadas": ataques,
        "tasa_deteccion_porcentaje": porcentaje,
    }
