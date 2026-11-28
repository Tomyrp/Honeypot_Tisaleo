import hashlib
from app.database import engine, Base, SessionLocal
from app.models import UsuarioSenuelo, ProductoInventarioSenuelo

def inicializar_datos_semilla():
    """Crea las tablas y carga usuarios y lotes sintéticos de Tisaleo (Cumplimiento LOPDP)."""
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        # 1. Si la tabla de usuarios está vacía, insertamos 3 cuentas señuelo
        if db.query(UsuarioSenuelo).count() == 0:
            db.add_all([
                UsuarioSenuelo(
                    username="admin_tisaleo",
                    correo="admin@productorestisaleo.ec",
                    password_hash=hashlib.sha256("TisaleoAdmin2026!".encode()).hexdigest(),
                    rol="administrador_comercial",
                    asociacion="Unión de Productores de Mora del Cantón Tisaleo"
                ),
                UsuarioSenuelo(
                    username="prod_mora_alobamba",
                    correo="acopio.alobamba@productorestisaleo.ec",
                    password_hash=hashlib.sha256("MoraCastilla2026*".encode()).hexdigest(),
                    rol="productor_tisaleo",
                    asociacion="Asociación Agropecuaria San Isidro de Tisaleo"
                ),
                UsuarioSenuelo(
                    username="bodega_central",
                    correo="inventario@productorestisaleo.ec",
                    password_hash=hashlib.sha256("InventarioTisaleo99#".encode()).hexdigest(),
                    rol="operador_inventario",
                    asociacion="Centro de Acopio Cantonal Tisaleo"
                )
            ])
            db.commit()

        # 2. Si el inventario está vacío, insertamos 3 lotes señuelo de Mora y Fresa
        if db.query(ProductoInventarioSenuelo).count() == 0:
            db.add_all([
                ProductoInventarioSenuelo(
                    codigo_lote="LOTE-TIS-2026-001",
                    producto="Mora de Castilla Orgánica",
                    variedad="Castilla Sin Espina",
                    productor="Asociación San Isidro - Tisaleo",
                    sector="Santa Lucía Arriba",
                    cantidad_gavetas=140,
                    precio_unitario_usd=13.50,
                    calidad_exportacion=True
                ),
                ProductoInventarioSenuelo(
                    codigo_lote="LOTE-TIS-2026-002",
                    producto="Mora de Castilla Tradicional",
                    variedad="Castilla Con Espina",
                    productor="Productores Unidos de Alobamba",
                    sector="Alobamba - Tisaleo",
                    cantidad_gavetas=215,
                    precio_unitario_usd=12.00,
                    calidad_exportacion=True
                ),
                ProductoInventarioSenuelo(
                    codigo_lote="LOTE-TIS-2026-003",
                    producto="Fresa de Altura Seleccionada",
                    variedad="Albión",
                    productor="Finca Agroecológica El Calvario",
                    sector="El Calvario - Tisaleo",
                    cantidad_gavetas=95,
                    precio_unitario_usd=15.25,
                    calidad_exportacion=True
                )
            ])
            db.commit()
    finally:
        db.close()