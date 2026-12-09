from datetime import datetime, timezone
from sqlalchemy import Boolean, Column, DateTime, Float, Integer, String, Text
from app.database import Base


def utc_now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class UsuarioSenuelo(Base):
    """Tabla señuelo de cuentas comerciales sintéticas (Cumplimiento LOPDP)."""
    __tablename__ = "usuarios_senuelo"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(80), unique=True, index=True, nullable=False)
    correo = Column(String(120), unique=True, nullable=False)
    password_hash = Column(String(255), nullable=False)
    rol = Column(String(40), default="productor")
    asociacion = Column(String(120), default="Asociación de Emprendedores de Tisaleo")
    fecha_registro = Column(DateTime, default=utc_now)


class ProductoInventarioSenuelo(Base):
    """Tabla señuelo del catálogo comercial multipropósito del cantón Tisaleo."""
    __tablename__ = "inventario_tisaleo"

    id = Column(Integer, primary_key=True, index=True)
    codigo_lote = Column(String(40), unique=True, index=True, nullable=False)
    producto = Column(String(120), nullable=False)
    categoria = Column(String(80), default="Agroindustria", nullable=False)
    productor = Column(String(120), nullable=False)
    sector = Column(String(80), default="Santa Lucía", nullable=False)
    unidades_disponibles = Column(Integer, nullable=False)
    precio_unitario_usd = Column(Float, nullable=False)
    disponible_venta = Column(Boolean, default=True)


class RegistroAuditoriaHoneypot(Base):
    """Tabla de evidencias perimetrales en UTC protegida bajo mínimo privilegio (16 columnas)."""
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime, default=utc_now, index=True, nullable=False)
    ip_origen = Column(String(64), index=True, nullable=False)
    metodo_http = Column(String(16), nullable=False)
    endpoint = Column(String(255), index=True, nullable=False)
    query_params = Column(Text, nullable=True)
    user_agent = Column(String(500), nullable=True)
    payload_capturado = Column(Text, nullable=True)
    codigo_respuesta = Column(Integer, default=200, nullable=False)
    es_ataque = Column(Boolean, default=False, index=True, nullable=False)
    tipo_ataque = Column(String(100), default="Tráfico Normal", nullable=False)
    categoria_stride = Column(String(80), default="Ninguna (Operación Normal)", nullable=False)
    activo_magerit = Column(String(120), default="API REST Perimetral de Gestión Comercial", nullable=False)
    nivel_severidad = Column(String(30), default="BAJO", nullable=False)
    puntaje_riesgo = Column(Float, default=1.2, nullable=False)
    latencia_ms = Column(Float, default=10.0, nullable=False)
