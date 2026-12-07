"""SQLAlchemy engine and session management with PostgreSQL -> SQLite fallback."""

from __future__ import annotations

import logging
from typing import Generator

from sqlalchemy import create_engine, text
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from backend.config import settings

logger = logging.getLogger("sentrashield.database")


class Base(DeclarativeBase):
    """Declarative base shared by all SentraShield ORM models."""


def _create_resilient_engine():
    if not settings.FORCE_SQLITE and settings.DATABASE_URL.startswith("postgresql"):
        try:
            pg_engine = create_engine(
                settings.DATABASE_URL,
                pool_pre_ping=True,
                connect_args={"connect_timeout": 2},
            )
            with pg_engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            logger.info("Connected to PostgreSQL database.")
            return pg_engine, "postgresql"
        except Exception as exc:
            logger.warning(
                "PostgreSQL unavailable (%s). Falling back to SQLite at %s",
                exc,
                settings.SQLITE_URL,
            )

    sqlite_engine = create_engine(
        settings.SQLITE_URL,
        connect_args={"check_same_thread": False},
    )
    logger.info("Using SQLite database at %s", settings.SQLITE_URL)
    return sqlite_engine, "sqlite"


engine, ACTIVE_DB_BACKEND = _create_resilient_engine()
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency yielding a scoped SQLAlchemy session."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
