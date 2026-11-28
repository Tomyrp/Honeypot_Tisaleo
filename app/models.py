from datetime import datetime
from sqlalchemy import Column, Integer, String, Float, Text, DateTime, Boolean
from app.database import Base

class UsuarioSenuelo(Base):
    """Tabla señuelo de usuarios/productores (Sprint 01 - Figura 11 y Figura 17)"""
    __tablename__ = "usuarios_senuelo"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(80), unique=True, index=True, nullable=False)
    correo = Column(String(120), unique=True, nullable=False)
    password_hash = Column(String(255), nullable=False)
    rol = Column(String(40), default="productor_tisaleo")
    asociacion = Column(String(120), default="Asociación de Productores de Mora de Tisaleo")
    fecha_registro = Column(DateTime, default=datetime.utcnow)

class ProductoInventarioSenuelo(Base):
    """Tabla señuelo del catálogo agrícola de mora y fresa (Sprint 02 - Figuras 13 y 14)"""
    __tablename__ = "inventario_tisaleo"

    id = Column(Integer, primary_key=True, index=True)
    codigo_lote = Column(String(40), unique=True, index=True, nullable=False)
    producto = Column(String(120), nullable=False)
    variedad = Column(String(80), nullable=False)
    productor = Column(String(120), nullable=False)
    sector = Column(String(80), default="Santa Lucía - Tisaleo")
    cantidad_gavetas = Column(Integer, nullable=False)
    precio_unitario_usd = Column(Float, nullable=False)
    calidad_exportacion = Column(Boolean, default=True)

class RegistroAuditoriaHoneypot(Base):
    """Tabla inmutable de bitácoras forenses de ataques (Sprint 02 - Figura 12)"""
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True, nullable=False)
    ip_origen = Column(String(60), index=True, nullable=False)
    metodo_http = Column(String(16), nullable=False)
    endpoint = Column(String(255), index=True, nullable=False)
    query_params = Column(Text, nullable=True)
    user_agent = Column(String(500), nullable=True)
    payload_capturado = Column(Text, nullable=True)
    codigo_respuesta = Column(Integer, default=200)
    es_ataque = Column(Boolean, default=False, index=True)
    tipo_ataque = Column(String(100), default="Tráfico Legítimo")
    categoria_stride = Column(String(80), default="Ninguna")
    activo_magerit = Column(String(100), default="API REST Comercial")
    nivel_severidad = Column(String(30), default="BAJO")
    puntaje_riesgo = Column(Float, default=1.0)
    latencia_ms = Column(Float, default=12.5)