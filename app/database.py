import os
from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker

# Se conecta a PostgreSQL cuando le pasamos la variable DATABASE_URL
# o crea automáticamente la base local honeypot_tisaleo.db para pruebas inmediatas
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./honeypot_tisaleo.db")

connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}

engine = create_engine(DATABASE_URL, connect_args=connect_args, pool_pre_ping=True)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()