"""Fleet health, cold-start maturity, and device state endpoints."""

from __future__ import annotations

import json

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import asc, select
from sqlalchemy.orm import Session

from app.core.baseline_engine import COLD_START_K, compute_cold_start_alpha, compute_cold_start_maturity_pct
from app.db.database import get_db
from app.db.models import Device, Incident, User
from app.response.emulator import get_device_state
from app.security.auth import require_roles

router = APIRouter(prefix="/api/v1/fleet", tags=["fleet"])

READ_ROLES = ("ADMIN", "RESPONDER", "ANALYST", "AUDITOR")


def _serialize_device(dev: Device, open_incidents: int = 0) -> dict:
    state = get_device_state(dev)
    alpha = compute_cold_start_alpha(dev.observation_count, COLD_START_K)
    return {
        "device_id": dev.device_id,
        "hostname": dev.hostname,
        "role": dev.role,
        "vendor": dev.vendor,
        "os_version": dev.os_version,
        "mgmt_ip": dev.mgmt_ip,
        "site": dev.site,
        "status": dev.status,
        "is_cold_start": dev.is_cold_start,
        "observation_count": dev.observation_count,
        "cold_start_k": int(COLD_START_K),
        "cold_start_alpha": alpha,
        "cold_start_maturity_pct": compute_cold_start_maturity_pct(dev.observation_count, COLD_START_K),
        "role_weight_pct": round((1.0 - alpha) * 100.0, 1),
        "state_sha256": dev.state_sha256,
        "active_tunnels": len(state.get("tunnels", [])),
        "active_routes": len(state.get("routes", [])),
        "active_sessions": len(state.get("sessions", [])),
        "open_incidents": open_incidents,
        "updated_at": dev.updated_at.isoformat() if dev.updated_at else None,
    }


@router.get("")
def list_fleet(
    _user: User = Depends(require_roles(READ_ROLES)),
    db: Session = Depends(get_db),
):
    devices = list(db.execute(select(Device).order_by(asc(Device.device_id))).scalars().all())
    open_incs = list(db.execute(select(Incident).where(Incident.status == "open")).scalars().all())
    counts: dict[str, int] = {}
    for inc in open_incs:
        counts[inc.device_id] = counts.get(inc.device_id, 0) + 1
    return {
        "devices": [_serialize_device(d, counts.get(d.device_id, 0)) for d in devices],
        "total": len(devices),
    }


@router.get("/{device_id}")
def get_device(
    device_id: str,
    _user: User = Depends(require_roles(READ_ROLES)),
    db: Session = Depends(get_db),
):
    dev = db.execute(select(Device).where(Device.device_id == device_id)).scalar_one_or_none()
    if not dev:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found")
    open_count = len(
        list(db.execute(select(Incident).where(Incident.device_id == device_id, Incident.status == "open")).scalars().all())
    )
    payload = _serialize_device(dev, open_count)
    payload["state"] = get_device_state(dev)
    payload["baseline_config"] = dev.baseline_config
    return payload
