"""EdgeSentinel FastAPI application entrypoint."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app import __version__
from app.api import (
    audit_routes,
    auth_routes,
    fleet_routes,
    incident_routes,
    lofo_routes,
    registry_routes,
    scenario_routes,
    response_routes,
    telemetry_routes,
)
from app.config import get_settings
from app.core.neural_scorer import get_default_neural_scorer
from app.db.database import SessionLocal, init_db
from app.db.storage_adapters import get_storage_adapter
from app.security.auth import ACCESS_COOKIE_NAME, decode_token
from app.security.headers import PayloadLimitMiddleware, SecurityHeadersMiddleware
from app.security.rate_limit import RateLimitMiddleware
from app.seed import seed_database
from app.ws import broadcaster

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
)
logger = logging.getLogger("edgesentinel")


def create_app(*, auto_seed: bool = True, run_initial_lofo: bool = True) -> FastAPI:
    settings = get_settings()

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        settings.ensure_secrets_configured()
        init_db()
        # Warm CPU PyTorch neural chain scorer once on boot
        get_default_neural_scorer()
        if auto_seed:
            with SessionLocal() as db:
                seed_database(db, run_initial_lofo=run_initial_lofo)
        logger.info("EdgeSentinel v%s ready (storage=%s)", __version__, settings.storage_backend)
        yield

    application = FastAPI(
        title="EdgeSentinel API",
        version=__version__,
        description="Behaviour-based zero-day detection & reversible response for agentless edge devices.",
        docs_url=None if settings.is_production else "/docs",
        redoc_url=None if settings.is_production else "/redoc",
        openapi_url=None if settings.is_production else "/openapi.json",
        lifespan=lifespan,
    )

    @application.exception_handler(Exception)
    async def unhandled_exception_handler(_request: Request, exc: Exception):
        logger.error("Unhandled server error: %s", type(exc).__name__)
        return JSONResponse(status_code=500, content={"detail": "Internal server error"})

    # Hardening middleware stack
    application.add_middleware(PayloadLimitMiddleware)
    application.add_middleware(RateLimitMiddleware)
    application.add_middleware(SecurityHeadersMiddleware)
    application.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Content-Type", "Authorization", "X-CSRF-Token", "X-Collector-Signature", "X-Collector-Timestamp"],
    )

    # Routers
    application.include_router(auth_routes.router)
    application.include_router(fleet_routes.router)
    application.include_router(telemetry_routes.router)
    application.include_router(incident_routes.router)
    application.include_router(response_routes.router)
    application.include_router(scenario_routes.router)
    application.include_router(lofo_routes.router)
    application.include_router(audit_routes.router)
    application.include_router(registry_routes.router)

    @application.get("/", tags=["system"])
    def root_status():
        return {"service": "EdgeSentinel API", "status": "ok"}

    @application.get("/api/v1/health", tags=["system"])
    def health():
        return {
            "status": "ok",
            "service": "EdgeSentinel",
            "version": __version__,
            "scorer_backend": get_default_neural_scorer().backend_name,
            "storage": get_storage_adapter().health(),
            "ws_clients": broadcaster.active_count,
        }

    @application.websocket("/ws/telemetry")
    async def ws_telemetry(websocket: WebSocket):
        # Defend against Cross-Site WebSocket Hijacking (CSWSH) when Origin header is present
        origin = websocket.headers.get("origin", "").strip()
        if origin and origin not in set(settings.cors_origin_list):
            await websocket.close(code=4403)
            return

        token = websocket.cookies.get(ACCESS_COOKIE_NAME)
        expected_typ = "access"
        if not token:
            query_token = websocket.query_params.get("token", "")
            if query_token:
                token = query_token
                expected_typ = "ws"
        if not token:
            await websocket.close(code=4401)
            return
        try:
            decode_token(token, expected_typ=expected_typ)
        except HTTPException:
            await websocket.close(code=4401)
            return

        await broadcaster.connect(websocket)
        try:
            await websocket.send_json({"type": "connected", "data": {"status": "streaming"}})
            while True:
                # Keepalive receive (clients send ping text)
                msg = await websocket.receive_text()
                if msg == "ping":
                    await websocket.send_json({"type": "pong", "data": {}})
        except WebSocketDisconnect:
            await broadcaster.disconnect(websocket)
        except Exception:
            await broadcaster.disconnect(websocket)

    return application


app = create_app(auto_seed=True, run_initial_lofo=not get_settings().skip_initial_lofo)
