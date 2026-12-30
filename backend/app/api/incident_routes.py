"""Correlated incident listing and detail endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.core.pipeline import incident_to_dict
from app.db.database import get_db
from app.db.models import ContainmentAction, Incident, User
from app.response.action_engine import action_to_dict
from app.security.auth import require_roles

router = APIRouter(prefix="/api/v1/incidents", tags=["incidents"])

READ_ROLES = ("ADMIN", "RESPONDER", "ANALYST", "AUDITOR")


@router.get("")
def list_incidents(
    status_filter: str | None = Query(default=None, alias="status", max_length=32),
    limit: int = Query(default=50, ge=1, le=200),
    _user: User = Depends(require_roles(READ_ROLES)),
    db: Session = Depends(get_db),
):
    stmt = select(Incident)
    if status_filter:
        stmt = stmt.where(Incident.status == status_filter)
    stmt = stmt.order_by(desc(Incident.created_at)).limit(limit)
    rows = list(db.execute(stmt).scalars().all())
    return {
        "incidents": [incident_to_dict(r) for r in rows],
        "count": len(rows),
    }


@router.get("/{incident_id}")
def get_incident(
    incident_id: str,
    _user: User = Depends(require_roles(READ_ROLES)),
    db: Session = Depends(get_db),
):
    row = db.execute(select(Incident).where(Incident.incident_id == incident_id)).scalar_one_or_none()
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    actions = list(
        db.execute(
            select(ContainmentAction)
            .where(ContainmentAction.incident_id == incident_id)
            .order_by(desc(ContainmentAction.executed_at))
        )
        .scalars()
        .all()
    )
    data = incident_to_dict(row)
    data["actions"] = [action_to_dict(a) for a in actions]
    return data
