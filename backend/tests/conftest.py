"""Shared pytest fixtures for EdgeSentinel backend tests (strictly isolated temp SQLite DB)."""

from __future__ import annotations

import os
import secrets
import sys
import tempfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

BACKEND_ROOT = Path(__file__).resolve().parent.parent
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

# Configure isolated temp DB & CSPRNG test secrets once (idempotent if imported twice).
if not os.environ.get("ES_PYTEST_BOOTSTRAPPED"):
    _TEMP_DB_DIR = Path(tempfile.mkdtemp(prefix="edgesentinel_pytest_"))
    _TEST_DB_FILE = _TEMP_DB_DIR / "test_edgesentinel.db"
    os.environ["APP_ENV"] = "test"
    os.environ["DATABASE_URL"] = f"sqlite:///{_TEST_DB_FILE.as_posix()}"
    os.environ["STORAGE_BACKEND"] = "sqlite"
    os.environ["JWT_SECRET"] = secrets.token_urlsafe(48)
    os.environ["COLLECTOR_HMAC_SECRET"] = secrets.token_urlsafe(48)
    os.environ["CSRF_SECRET"] = secrets.token_urlsafe(48)
    os.environ["COOKIE_SECURE"] = "false"
    os.environ["RATE_LIMIT_PER_MINUTE"] = "400"
    os.environ["DEMO_ADMIN_PASSWORD"] = f"Adm-{secrets.token_urlsafe(12)}"
    os.environ["DEMO_RESPONDER_PASSWORD"] = f"Rsp-{secrets.token_urlsafe(12)}"
    os.environ["DEMO_ANALYST_PASSWORD"] = f"Anl-{secrets.token_urlsafe(12)}"
    os.environ["DEMO_AUDITOR_PASSWORD"] = f"Aud-{secrets.token_urlsafe(12)}"
    os.environ["ES_PYTEST_BOOTSTRAPPED"] = "1"

    from app.config import reset_settings_cache

    reset_settings_cache()


@pytest.fixture(scope="session")
def test_env_vars():
    return {
        k: os.environ[k]
        for k in (
            "APP_ENV",
            "DATABASE_URL",
            "STORAGE_BACKEND",
            "JWT_SECRET",
            "COLLECTOR_HMAC_SECRET",
            "CSRF_SECRET",
            "DEMO_ADMIN_PASSWORD",
            "DEMO_RESPONDER_PASSWORD",
            "DEMO_ANALYST_PASSWORD",
            "DEMO_AUDITOR_PASSWORD",
        )
    }


@pytest.fixture(scope="session")
def client(test_env_vars):
    from app.db.database import Base, SessionLocal, engine
    from app.main import create_app
    from app.seed import seed_database

    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    with SessionLocal() as db:
        seed_database(db, run_initial_lofo=False)

    app = create_app(auto_seed=False, run_initial_lofo=False)
    app.state.login_rate_limit = 200
    app.state.api_rate_limit = 500
    with TestClient(app) as tc:
        yield tc


def login_as(client: TestClient, username: str, password: str) -> dict:
    from app.security.rate_limit import rate_limiter

    rate_limiter.reset()
    resp = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    data = resp.json()
    return {"csrf": data["csrf_token"], "cookies": dict(resp.cookies)}


def csrf_headers(csrf_token: str) -> dict:
    return {"X-CSRF-Token": csrf_token}
