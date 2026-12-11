import os

from sqlalchemy import create_engine, text
from sqlalchemy.orm import DeclarativeBase, sessionmaker


DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./agentlock.db")
connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(DATABASE_URL, connect_args=connect_args)
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


class Base(DeclarativeBase):
    pass


def ensure_schema(target_engine=engine):
    """Apply backwards-compatible additive columns for existing SQLite databases."""
    if target_engine.dialect.name != "sqlite":
        return
    with target_engine.begin() as conn:
        for table in ("tool_requests", "approvals"):
            exists = conn.execute(
                text("SELECT name FROM sqlite_master WHERE type='table' AND name=:name"),
                {"name": table},
            ).fetchone()
            if not exists:
                continue
            columns = {row[1] for row in conn.execute(text(f"PRAGMA table_info({table})")).fetchall()}
            if "request_hash" not in columns:
                conn.execute(text(f"ALTER TABLE {table} ADD COLUMN request_hash VARCHAR(64)"))
            if table == "tool_requests" and "external_request_id" not in columns:
                conn.execute(text("ALTER TABLE tool_requests ADD COLUMN external_request_id VARCHAR(120)"))


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
