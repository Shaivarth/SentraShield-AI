"""Application configuration via environment variables with safe local defaults."""

from __future__ import annotations

from pathlib import Path
from typing import List

from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(Path(__file__).resolve().parent / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    APP_NAME: str = "SentraShield AI"
    APP_VERSION: str = "1.0.0"

    DATABASE_URL: str = "postgresql+psycopg2://postgres:postgres@localhost:5432/sentrashield"
    SQLITE_URL: str = f"sqlite:///{(ROOT_DIR / 'sentrashield.db').as_posix()}"
    FORCE_SQLITE: bool = False

    JWT_SECRET_KEY: str = "sentrashield-dev-secret-change-in-production"
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 720

    CORRELATION_WINDOW_MINUTES: int = 30
    CORS_ORIGINS: str = "http://localhost:5173,http://127.0.0.1:5173"

    @property
    def cors_origin_list(self) -> List[str]:
        return [origin.strip() for origin in self.CORS_ORIGINS.split(",") if origin.strip()]


settings = Settings()
