"""SQLAlchemy database engine, session management, and declarative Base."""

from __future__ import annotations

from collections.abc import Generator
from pathlib import Path

from sqlalchemy import create_engine, event
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import get_settings


class Base(DeclarativeBase):
    """Declarative base for all CloudGuard ORM models."""


def _build_engine():
    settings = get_settings()
    url = settings.database_url
    connect_args: dict[str, object] = {}
    pool_kwargs: dict[str, object] = {}
    is_memory = False

    if url.startswith("sqlite"):
        raw_path = url.replace("sqlite:///", "", 1)
        if not raw_path or raw_path == ":memory:":
            is_memory = True
            pool_kwargs["poolclass"] = StaticPool
        else:
            Path(raw_path).parent.mkdir(parents=True, exist_ok=True)
        connect_args = {"check_same_thread": False}

    engine = create_engine(url, connect_args=connect_args, future=True, **pool_kwargs)

    if url.startswith("sqlite"):
        @event.listens_for(engine, "connect")
        def _set_sqlite_pragma(dbapi_connection, _connection_record):
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            if not is_memory:
                cursor.execute("PRAGMA journal_mode=WAL")
            cursor.close()

    return engine


engine = _build_engine()
SessionLocal = sessionmaker(bind=engine, autocommit=False, autoflush=False, future=True)


def init_db() -> None:
    """Create all tables if they do not yet exist."""
    from app.models import finding, scan  # noqa: F401
    Base.metadata.create_all(bind=engine)


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency yielding a scoped database session."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
