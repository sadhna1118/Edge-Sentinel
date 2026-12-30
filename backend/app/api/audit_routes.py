"""Tamper-evident hash-chained audit ledger endpoints."""

from __future__ import annotations

import json

from fastapi import APIRouter, Depends, Query
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.db.database import get_db
from app.db.models import AuditLog, User
from app.security.auth import require_roles
from app.storage.audit import verify_audit_chain

router = APIRouter(prefix="/api/v1/audit", tags=["audit"])

READ_ROLES = ("ADMIN", "RESPONDER", "ANALYST", "AUDITOR")


@router.get("")
def list_audit_logs(
    limit: int = Query(default=100, ge=1, le=500),
    _user: User = Depends(require_roles(READ_ROLES)),
    db: Session = Depends(get_db),
):
    rows = list(db.execute(select(AuditLog).order_by(desc(AuditLog.id)).limit(limit)).scalars().all())
    return {
        "entries": [
            {
                "id": r.id,
                "timestamp": r.timestamp,
                "actor": r.actor,
                "role": r.role,
                "action": r.action,
                "target": r.target,
                "outcome": r.outcome,
                "details": json.loads(r.details_json or "{}"),
                "prev_hash": r.prev_hash,
                "entry_hash": r.entry_hash,
            }
            for r in rows
        ],
        "count": len(rows),
    }


@router.get("/verify")
def verify_audit(
    _user: User = Depends(require_roles(READ_ROLES)),
    db: Session = Depends(get_db),
):
    return verify_audit_chain(db)
