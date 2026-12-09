from typing import Optional
from pydantic import BaseModel, Field


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=3, examples=["prod_lacteos_santalucia"])
    password: str = Field(..., min_length=1, examples=["SantaLucia2026*"])


class RegisterUserRequest(BaseModel):
    username: str = Field(..., min_length=3, examples=["socio_quinchicoto_09"])
    correo: Optional[str] = Field(default=None, examples=["ventas@emprendedorestisaleo.ec"])
    password: str = Field(..., min_length=6, examples=["ClaveSegura26!"])
    rol: Optional[str] = Field(default="productor", examples=["productor"])
    asociacion: Optional[str] = Field(
        default="Sector Quinchicoto",
        examples=["Sector Quinchicoto"]
    )
    asociacion_sector: Optional[str] = Field(default=None)


class ProductoCreateRequest(BaseModel):
    codigo_lote: str = Field(..., min_length=3, examples=["LOTE-TIS-2026-089"])
    producto: str = Field(..., min_length=2, examples=["Queso Maduro Artesanal 500g"])
    categoria: Optional[str] = Field(default="Lácteos", examples=["Lácteos"])
    variedad: Optional[str] = Field(default=None)
    productor: Optional[str] = Field(
        default="Asociación de Emprendedores de Tisaleo",
        examples=["Planta Láctea Santa Lucía"]
    )
    sector: str = Field(default="Santa Lucía", examples=["Santa Lucía"])
    unidades_disponibles: Optional[int] = Field(default=50, ge=1, examples=[85])
    cantidad_gavetas: Optional[int] = Field(default=None, ge=1)
    precio_unitario_usd: Optional[float] = Field(default=None, gt=0, examples=[12.50])
    precio_usd: Optional[float] = Field(default=None, gt=0)
    disponible_venta: bool = Field(default=True)
