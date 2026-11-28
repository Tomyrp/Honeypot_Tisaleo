from typing import Optional
from pydantic import BaseModel, Field

class LoginRequest(BaseModel):
    username: str = Field(..., examples=["prod_mora_alobamba"])
    password: str = Field(..., examples=["MoraCastilla2026*"])

class RegisterUserRequest(BaseModel):
    username: str = Field(..., examples=["asoc_productores_01"])
    correo: str = Field(..., examples=["ventas@productorestisaleo.ec"])
    password: str = Field(..., examples=["ClaveSegura2026!"])
    rol: Optional[str] = Field(default="productor_tisaleo", examples=["productor_tisaleo"])
    asociacion: Optional[str] = Field(
        default="Asociación Agropecuaria Cantón Tisaleo",
        examples=["Asociación Agropecuaria Cantón Tisaleo"]
    )

class ProductoCreateRequest(BaseModel):
    codigo_lote: str = Field(..., examples=["LOTE-TIS-2026-089"])
    producto: str = Field(..., examples=["Mora de Castilla Seleccionada"])
    variedad: str = Field(..., examples=["Castilla Sin Espina"])
    productor: str = Field(..., examples=["Finca San Isidro - Tisaleo"])
    sector: str = Field(default="Santa Lucía - Tisaleo", examples=["Alobamba - Tisaleo"])
    cantidad_gavetas: int = Field(..., examples=[85])
    precio_unitario_usd: float = Field(..., examples=[14.50])
    calidad_exportacion: bool = Field(default=True)