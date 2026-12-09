import hashlib
from sqlalchemy import text
from sqlalchemy.engine import make_url
from app.database import AdminSessionLocal, Base, admin_engine, ADMIN_DATABASE_URL, DATABASE_URL
from app.models import ProductoInventarioSenuelo, UsuarioSenuelo


def _modulo_sql_driver(driver: str):
    """Devuelve el módulo de composición segura de SQL del controlador PostgreSQL en uso."""
    if driver == "psycopg":
        from psycopg import sql as modulo_sql
    else:
        from psycopg2 import sql as modulo_sql
    return modulo_sql


def _aplicar_privilegios_minimos_postgres():
    """Configura el rol operativo con INSERT/SELECT exclusivo en audit_logs (SG04 / CP17).

    El nombre y la contraseña del rol se toman de DATABASE_URL (sin credenciales en el código)
    y las sentencias se componen con identificadores y literales escapados por el controlador.
    """
    if not ADMIN_DATABASE_URL.startswith("postgresql"):
        return

    url_operativa = make_url(DATABASE_URL)
    app_role = url_operativa.username
    app_pass = url_operativa.password
    if not app_role or not app_pass or not app_role.isidentifier():
        return

    with admin_engine.begin() as conn:
        existe = conn.execute(
            text("SELECT 1 FROM pg_roles WHERE rolname = :rol"),
            {"rol": app_role},
        ).scalar()

        sql = _modulo_sql_driver(conn.dialect.driver)
        rol = sql.Identifier(app_role)
        sentencias = [
            sql.SQL("GRANT USAGE ON SCHEMA public TO {}").format(rol),
            sql.SQL("GRANT SELECT, INSERT, UPDATE ON usuarios_senuelo, inventario_tisaleo TO {}").format(rol),
            sql.SQL("GRANT SELECT, INSERT ON audit_logs TO {}").format(rol),
            sql.SQL("REVOKE UPDATE, DELETE, TRUNCATE ON audit_logs FROM {}").format(rol),
            sql.SQL("GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO {}").format(rol),
        ]
        if not existe:
            sentencias.insert(
                0, sql.SQL("CREATE ROLE {} WITH LOGIN PASSWORD {}").format(rol, sql.Literal(app_pass))
            )

        cursor = conn.connection.cursor()
        try:
            for sentencia in sentencias:
                cursor.execute(sentencia)
        finally:
            cursor.close()


def inicializar_datos_semilla():
    """Crea tablas, aplica mínimo privilegio SQL y carga registros comerciales sintéticos (LOPDP)."""
    Base.metadata.create_all(bind=admin_engine)
    _aplicar_privilegios_minimos_postgres()

    db = AdminSessionLocal()
    try:
        if db.query(UsuarioSenuelo).count() == 0:
            db.add_all(
                [
                    UsuarioSenuelo(
                        username="admin_tisaleo",
                        correo="admin@emprendedorestisaleo.ec",
                        password_hash=hashlib.sha256("TisaleoAdmin2026!".encode()).hexdigest(),
                        rol="admin",
                        asociacion="Centro Acopio Central",
                    ),
                    UsuarioSenuelo(
                        username="prod_lacteos_santalucia",
                        correo="lacteos.santalucia@emprendedorestisaleo.ec",
                        password_hash=hashlib.sha256("SantaLucia2026*".encode()).hexdigest(),
                        rol="productor",
                        asociacion="Sector Santa Lucía",
                    ),
                    UsuarioSenuelo(
                        username="bodega_central",
                        correo="inventario@emprendedorestisaleo.ec",
                        password_hash=hashlib.sha256("InventarioTisaleo99#".encode()).hexdigest(),
                        rol="operador",
                        asociacion="Acopio Santa Lucía",
                    ),
                    UsuarioSenuelo(
                        username="asoc_quinchicoto_01",
                        correo="quinchicoto@emprendedorestisaleo.ec",
                        password_hash=hashlib.sha256("Quinchicoto2026#".encode()).hexdigest(),
                        rol="productor",
                        asociacion="Sector Quinchicoto",
                    ),
                ]
            )
            db.commit()

        if db.query(ProductoInventarioSenuelo).count() == 0:
            db.add_all(
                [
                    ProductoInventarioSenuelo(
                        codigo_lote="LOTE-TIS-2026-001",
                        producto="Queso Fresco Artesanal Pasteurizado",
                        categoria="Lácteos",
                        productor="Emprendedores Lácteos Santa Lucía",
                        sector="Santa Lucía",
                        unidades_disponibles=120,
                        precio_unitario_usd=3.50,
                        disponible_venta=True,
                    ),
                    ProductoInventarioSenuelo(
                        codigo_lote="LOTE-TIS-2026-002",
                        producto="Pulpa Procesada Agroindustrial 500g",
                        categoria="Agroindustria",
                        productor="Planta Asociativa Quinchicoto",
                        sector="Quinchicoto",
                        unidades_disponibles=180,
                        precio_unitario_usd=4.25,
                        disponible_venta=True,
                    ),
                    ProductoInventarioSenuelo(
                        codigo_lote="LOTE-TIS-2026-003",
                        producto="Calzado de Cuero Línea Trabajo",
                        categoria="Calzado",
                        productor="Taller Manufacturero Central Tisaleo",
                        sector="Centro Cantonal",
                        unidades_disponibles=65,
                        precio_unitario_usd=28.00,
                        disponible_venta=True,
                    ),
                    ProductoInventarioSenuelo(
                        codigo_lote="LOTE-TIS-2026-004",
                        producto="Canasta Productiva Local Seleccionada",
                        categoria="Frutales",
                        productor="Asociación Productiva Santa Lucía",
                        sector="Santa Lucía",
                        unidades_disponibles=90,
                        precio_unitario_usd=14.50,
                        disponible_venta=True,
                    ),
                ]
            )
            db.commit()
    finally:
        db.close()
