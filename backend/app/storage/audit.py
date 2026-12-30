"""Tamper-evident SHA-256 hash-chained audit ledger."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import asc, desc, select
from sqlalchemy.orm import Session

from app.db.models import AuditLog

GENESIS_HASH = "0" * 64


def compute_audit_hash(
    timestamp: str,
    actor: str,
    role: str,
    action: str,
    target: str,
    outcome: str,
    details_json: str,
    prev_hash: str,
) -> str:
    payload = {
        "timestamp": timestamp,
        "actor": actor,
        "role": role,
        "action": action,
        "target": target,
        "outcome": outcome,
        "details_json": details_json,
        "prev_hash": prev_hash,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def append_audit_log(
    db: Session,
    *,
    actor: str,
    role: str,
    action: str,
    target: str,
    outcome: str = "success",
    details: Optional[Dict[str, Any]] = None,
    commit: bool = True,
) -> AuditLog:
    last_entry = db.execute(select(AuditLog).order_by(desc(AuditLog.id)).limit(1)).scalar_one_or_none()
    prev_hash = last_entry.entry_hash if last_entry else GENESIS_HASH
    ts = datetime.now(timezone.utc).isoformat()
    details_json = json.dumps(details or {}, sort_keys=True, separators=(",", ":"), default=str)
    entry_hash = compute_audit_hash(ts, actor, role, action, target, outcome, details_json, prev_hash)

    row = AuditLog(
        timestamp=ts,
        actor=actor[:64],
        role=role[:32],
        action=action[:64],
        target=target[:128],
        outcome=outcome[:32],
        details_json=details_json,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
    )
    db.add(row)
    if commit:
        db.commit()
        db.refresh(row)
    else:
        db.flush()
    return row


def verify_audit_chain(db: Session) -> Dict[str, Any]:
    rows: List[AuditLog] = list(db.execute(select(AuditLog).order_by(asc(AuditLog.id))).scalars().all())
    expected_prev = GENESIS_HASH
    for row in rows:
        if row.prev_hash != expected_prev:
            return {
                "valid": False,
                "total_entries": len(rows),
                "broken_at_id": row.id,
                "reason": "prev_hash linkage broken",
                "expected_hash": expected_prev,
                "actual_hash": row.prev_hash,
                "head_hash": rows[-1].entry_hash if rows else GENESIS_HASH,
                "checked_at": datetime.now(timezone.utc).isoformat(),
            }
        recomputed = compute_audit_hash(
            row.timestamp,
            row.actor,
            row.role,
            row.action,
            row.target,
            row.outcome,
            row.details_json,
            row.prev_hash,
        )
        if recomputed != row.entry_hash:
            return {
                "valid": False,
                "total_entries": len(rows),
                "broken_at_id": row.id,
                "reason": "entry_hash mismatch (record contents modified)",
                "expected_hash": recomputed,
                "actual_hash": row.entry_hash,
                "head_hash": rows[-1].entry_hash if rows else GENESIS_HASH,
                "checked_at": datetime.now(timezone.utc).isoformat(),
            }
        expected_prev = row.entry_hash

    return {
        "valid": True,
        "total_entries": len(rows),
        "broken_at_id": None,
        "reason": None,
        "expected_hash": expected_prev,
        "actual_hash": expected_prev,
        "head_hash": rows[-1].entry_hash if rows else GENESIS_HASH,
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }
