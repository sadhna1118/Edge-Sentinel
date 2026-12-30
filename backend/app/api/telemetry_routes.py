"""Telemetry feed, HMAC-authenticated collector ingestion, and change tickets."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.collector.base import RawEnvelope
from app.core.pipeline import ingest_envelope
from app.db.database import get_db
from app.db.models import ChangeTicket, TelemetryEvent, User
from app.schemas import CollectorIngestRequest, TicketCreateRequest
from app.security.auth import require_roles
from app.security.csrf import verify_csrf
from app.security.hmac_verify import SIGNATURE_HEADER, TIMESTAMP_HEADER, verify_collector_hmac
from app.storage.audit import append_audit_log
from app.ws import broadcaster

router = APIRouter(prefix="/api/v1", tags=["telemetry"])

READ_ROLES = ("ADMIN", "RESPONDER", "ANALYST", "AUDITOR")
WRITE_ROLES = ("ADMIN", "RESPONDER")


@router.get("/telemetry")
def list_telemetry(
    limit: int = Query(default=60, ge=1, le=250),
    plane: str | None = Query(default=None, max_length=32),
    device_id: str | None = Query(default=None, max_length=64),
    _user: User = Depends(require_roles(READ_ROLES)),
    db: Session = Depends(get_db),
):
    stmt = select(TelemetryEvent)
    if plane:
        stmt = stmt.where(TelemetryEvent.plane == plane)
    if device_id:
        stmt = stmt.where(TelemetryEvent.device_id == device_id)
    stmt = stmt.order_by(desc(TelemetryEvent.timestamp), desc(TelemetryEvent.ingested_at)).limit(limit)
    rows = list(db.execute(stmt).scalars().all())
    return {
        "events": [
            {
                "event_id": r.event_id,
                "timestamp": r.timestamp.isoformat(),
                "original_timestamp": r.original_timestamp,
                "clock_skew_seconds": r.clock_skew_seconds,
                "parser_name": r.parser_name,
                "vendor": r.vendor,
                "plane": r.plane,
                "device_id": r.device_id,
                "actor_id": r.actor_id,
                "event_type": r.event_type,
                "severity_hint": r.severity_hint,
                "baseline_deviation": r.baseline_deviation,
                "anomaly_score": r.anomaly_score,
                "ticket_id": r.ticket_id,
                "ticket_status": r.ticket_status,
                "scope_tag": r.scope_tag,
                "summary": r.summary,
                "incident_id": r.incident_id,
                "scenario_tag": r.scenario_tag,
            }
            for r in rows
        ],
        "count": len(rows),
    }


@router.post("/collector/ingest")
async def collector_ingest(
    request: Request,
    payload: CollectorIngestRequest,
    db: Session = Depends(get_db),
):
    """External collector endpoint secured strictly via HMAC-SHA256 + timestamp replay window."""
    raw_body = await request.body()
    settings = get_settings()
    if len(raw_body) > settings.max_payload_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"Payload exceeds limit of {settings.max_payload_bytes} bytes",
        )
    ts_header = request.headers.get(TIMESTAMP_HEADER, "")
    sig_header = request.headers.get(SIGNATURE_HEADER, "")
    verify_collector_hmac(ts_header, sig_header, raw_body)

    envelope = RawEnvelope(
        source_type=payload.source_type,
        payload=payload.payload,
        raw_line=payload.raw_line,
        device_hint=payload.device_hint,
        received_at=payload.received_at,
    )
    try:
        result = ingest_envelope(db, envelope, evaluate_chain=True, update_baseline=True)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    await broadcaster.broadcast("telemetry", result["event"])
    if result.get("incident"):
        await broadcaster.broadcast("incident", result["incident"])

    return result


@router.get("/tickets")
def list_tickets(
    _user: User = Depends(require_roles(READ_ROLES)),
    db: Session = Depends(get_db),
):
    rows = list(db.execute(select(ChangeTicket).order_by(desc(ChangeTicket.created_at))).scalars().all())
    return {
        "tickets": [
            {
                "ticket_id": t.ticket_id,
                "title": t.title,
                "device_id": t.device_id,
                "actor_id": t.actor_id,
                "team": t.team,
                "allowed_scopes": json.loads(t.allowed_scopes_json or "[]"),
                "status": t.status,
                "window_start": t.window_start.isoformat(),
                "window_end": t.window_end.isoformat(),
                "description": t.description,
            }
            for t in rows
        ],
        "count": len(rows),
    }


@router.post("/tickets", status_code=status.HTTP_201_CREATED)
def create_ticket(
    request: Request,
    payload: TicketCreateRequest,
    user: User = Depends(require_roles(WRITE_ROLES)),
    db: Session = Depends(get_db),
):
    if getattr(request.state, "user_via_cookie", False):
        verify_csrf(request)
    existing = db.execute(select(ChangeTicket).where(ChangeTicket.ticket_id == payload.ticket_id)).scalar_one_or_none()
    if existing:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Ticket ID already exists")

    try:
        win_start = datetime.fromisoformat(payload.window_start.replace("Z", "+00:00"))
        win_end = datetime.fromisoformat(payload.window_end.replace("Z", "+00:00"))
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid ISO-8601 window timestamp") from exc

    if win_start.tzinfo is None:
        win_start = win_start.replace(tzinfo=timezone.utc)
    if win_end.tzinfo is None:
        win_end = win_end.replace(tzinfo=timezone.utc)
    if win_end <= win_start:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="window_end must be after window_start")

    ticket = ChangeTicket(
        ticket_id=payload.ticket_id,
        title=payload.title,
        device_id=payload.device_id,
        actor_id=payload.actor_id,
        team=payload.team,
        allowed_scopes_json=json.dumps(payload.allowed_scopes),
        status="approved",
        window_start=win_start.astimezone(timezone.utc),
        window_end=win_end.astimezone(timezone.utc),
        description=payload.description,
    )
    db.add(ticket)
    db.flush()
    append_audit_log(
        db,
        actor=user.username,
        role=user.role,
        action="TICKET_CREATED",
        target=ticket.ticket_id,
        outcome="success",
        details={"device_id": ticket.device_id, "allowed_scopes": payload.allowed_scopes},
        commit=False,
    )
    db.commit()
    return {
        "ticket_id": ticket.ticket_id,
        "title": ticket.title,
        "device_id": ticket.device_id,
        "actor_id": ticket.actor_id,
        "allowed_scopes": payload.allowed_scopes,
        "status": ticket.status,
    }
