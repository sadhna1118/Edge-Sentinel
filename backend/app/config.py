"""Application configuration loaded strictly from environment / .env."""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from typing import List

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parent.parent
PROJECT_ROOT = BACKEND_DIR.parent
ENV_FILE = PROJECT_ROOT / ".env"


class Settings(BaseSettings):
    """Typed runtime settings with zero hardcoded secrets."""

    model_config = SettingsConfigDict(
        env_file=str(ENV_FILE) if ENV_FILE.exists() else None,
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    app_env: str = Field(default="development")
    app_host: str = Field(default="127.0.0.1")
    app_port: int = Field(default=8000, ge=1, le=65535)
    database_url: str = Field(default=f"sqlite:///{(BACKEND_DIR / 'edgesentinel.db').as_posix()}")
    storage_backend: str = Field(default="sqlite")

    clickhouse_url: str = Field(default="")
    opensearch_url: str = Field(default="")

    # Secrets must be supplied via .env or process environment.
    jwt_secret: str = Field(default="")
    collector_hmac_secret: str = Field(default="")
    csrf_secret: str = Field(default="")
    jwt_expire_minutes: int = Field(default=60, ge=5, le=1440)
    cookie_secure: bool = Field(default=False)
    skip_initial_lofo: bool = Field(default=False)
    scorer_backend: str = Field(default="auto")

    cors_origins: str = Field(default="http://127.0.0.1:3000,http://localhost:3000")

    max_payload_bytes: int = Field(default=524288, ge=1024, le=10_485_760)
    rate_limit_per_minute: int = Field(default=180, ge=10, le=5000)
    hmac_max_skew_seconds: int = Field(default=300, ge=30, le=3600)

    # Demo account passwords read exclusively from env/.env (never hardcoded in source).
    demo_admin_password: str = Field(default="")
    demo_responder_password: str = Field(default="")
    demo_analyst_password: str = Field(default="")
    demo_auditor_password: str = Field(default="")

    @field_validator("scorer_backend")
    @classmethod
    def validate_scorer_backend(cls, value: str) -> str:
        lowered = value.strip().lower()
        if lowered not in {"auto", "torch", "numpy"}:
            raise ValueError("SCORER_BACKEND must be one of: auto, torch, numpy")
        return lowered

    @field_validator("storage_backend")
    @classmethod
    def validate_storage_backend(cls, value: str) -> str:
        lowered = value.strip().lower()
        if lowered not in {"sqlite", "clickhouse", "opensearch"}:
            raise ValueError("STORAGE_BACKEND must be one of: sqlite, clickhouse, opensearch")
        return lowered

    @property
    def cors_origin_list(self) -> List[str]:
        return [item.strip().rstrip("/") for item in self.cors_origins.split(",") if item.strip()]

    def ensure_secrets_configured(self) -> None:
        missing = [
            name
            for name, val in (
                ("JWT_SECRET", self.jwt_secret),
                ("COLLECTOR_HMAC_SECRET", self.collector_hmac_secret),
                ("CSRF_SECRET", self.csrf_secret),
            )
            if not val or len(val) < 24
        ]
        if missing:
            raise RuntimeError(
                f"Missing or weak required secrets in environment/.env: {', '.join(missing)}. "
                "Generate them with secrets.token_urlsafe(48) or run start.ps1 / start.sh."
            )

    @property
    def is_production(self) -> bool:
        return self.app_env.strip().lower() == "production"


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    settings = Settings()
    # Respect explicit sqlite relative path anchored to BACKEND_DIR
    if settings.database_url == "sqlite:///./edgesentinel.db":
        db_path = (BACKEND_DIR / "edgesentinel.db").as_posix()
        settings = settings.model_copy(update={"database_url": f"sqlite:///{db_path}"})
    return settings


def reset_settings_cache() -> None:
    get_settings.cache_clear()
