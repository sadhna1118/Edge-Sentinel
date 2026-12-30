"""Allow-listed reversible containment engine with automatic snapshot & one-step undo."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, FrozenSet

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import ContainmentAction, Device, DeviceSnapshot, Incident
from app.response.emulator import get_device_state, save_device_state
from app.response.snapshot_manager import compute_unified_diff, create_snapshot, restore_snapshot
from app.storage.audit import append_audit_log

ALLOW_LISTED_ACTIONS: FrozenSet[str] = frozenset(
    {
        "ROLLBACK_CONFIG",
        "CLOSE_ROGUE_TUNNEL",
        "TERMINATE_ADMIN_SESSION",
        "REVERT_ROUTE_UPDATE",
    }
)


def action_to_dict(row: ContainmentAction) -> Dict[str, Any]:
    return {
        "action_id": row.action_id,
        "incident_id": row.incident_id,
        "device_id": row.device_id,
        "action_type": row.action_type,
        "status": row.status,
        "executed_by": row.executed_by,
        "undone_by": row.undone_by,
        "pre_snapshot_id": row.pre_snapshot_id,
        "pre_action_sha256": row.pre_action_sha256,
        "post_action_sha256": row.post_action_sha256,
        "restored_sha256": row.restored_sha256,
        "sha256_verified": row.sha256_verified,
        "action_diff": row.action_diff,
        "restore_diff": row.restore_diff,
        "params": json.loads(row.params_json or "{}"),
        "summary": row.summary,
        "executed_at": row.executed_at.isoformat() if row.executed_at else None,
        "undone_at": row.undone_at.isoformat() if row.undone_at else None,
    }


def execute_reversible_action(
    db: Session,
    *,
    incident_id: str,
    action_type: str,
    params: Dict[str, Any],
    actor: str,
    role: str,
) -> Dict[str, Any]:
    if action_type not in ALLOW_LISTED_ACTIONS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Action '{action_type}' is not in the allow-list",
        )

    incident = db.execute(select(Incident).where(Incident.incident_id == incident_id)).scalar_one_or_none()
    if not incident:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")

    device = db.execute(select(Device).where(Device.device_id == incident.device_id)).scalar_one_or_none()
    if not device:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found")

    # 1. Always capture cryptographic pre-action snapshot BEFORE any mutation
    snap = create_snapshot(
        db,
        device,
        label=f"pre-{action_type}-{incident_id}",
        created_by=actor,
        incident_id=incident_id,
    )
    pre_state = get_device_state(device)
    before_config = pre_state.get("running_config", "")
    new_state = json.loads(json.dumps(pre_state))
    summary = ""

    # 2. Apply strictly allow-listed reversible containment on the sandboxed device
    if action_type == "ROLLBACK_CONFIG":
        new_state["running_config"] = device.baseline_config
        new_state["tunnels"] = [t for t in new_state.get("tunnels", []) if t.get("authorized", True)]
        summary = f"Rolled back {device.device_id} running config to verified baseline"

    elif action_type == "CLOSE_ROGUE_TUNNEL":
        target_tunnel = str(params.get("tunnel_name") or "").strip()
        before_tunnels = new_state.get("tunnels", [])
        if target_tunnel:
            remaining = [t for t in before_tunnels if t.get("name") != target_tunnel]
            removed_count = len(before_tunnels) - len(remaining)
            if removed_count == 0:
                remaining = [t for t in before_tunnels if t.get("authorized", True)]
            new_state["tunnels"] = remaining
            cfg_lines = [ln for ln in before_config.splitlines() if target_tunnel not in ln]
            new_state["running_config"] = "\n".join(cfg_lines) + "\n"
            summary = f"Closed rogue tunnel '{target_tunnel}' on {device.device_id}"
        else:
            new_state["tunnels"] = [t for t in before_tunnels if t.get("authorized", True)]
            summary = f"Closed unauthorized tunnels on {device.device_id}"

    elif action_type == "TERMINATE_ADMIN_SESSION":
        target_sess = str(params.get("session_id") or "").strip()
        sessions = new_state.get("sessions", [])
        if target_sess and target_sess != "latest-suspicious":
            new_state["sessions"] = [s for s in sessions if s.get("session_id") != target_sess]
            summary = f"Terminated admin session '{target_sess}' on {device.device_id}"
        else:
            new_state["sessions"] = [s for s in sessions if not s.get("suspicious", False)]
            summary = f"Terminated suspicious admin sessions on {device.device_id}"

    elif action_type == "REVERT_ROUTE_UPDATE":
        target_prefix = str(params.get("prefix") or "").strip()
        routes = new_state.get("routes", [])
        if target_prefix:
            new_state["routes"] = [
                r for r in routes if r.get("baseline", True) or r.get("prefix") != target_prefix
            ]
            cfg_lines = [ln for ln in before_config.splitlines() if target_prefix not in ln]
            new_state["running_config"] = "\n".join(cfg_lines) + "\n"
            summary = f"Reverted route update for prefix '{target_prefix}' on {device.device_id}"
        else:
            new_state["routes"] = [r for r in routes if r.get("baseline", True)]
            summary = f"Reverted non-baseline routing entries on {device.device_id}"

    post_sha256 = save_device_state(device, new_state)
    action_diff = compute_unified_diff(
        before_config,
        new_state.get("running_config", ""),
        fromfile=f"{device.device_id}:pre-action",
        tofile=f"{device.device_id}:post-{action_type}",
    )
    if not action_diff:
        action_diff = compute_unified_diff(
            json.dumps(pre_state, sort_keys=True, indent=2),
            json.dumps(new_state, sort_keys=True, indent=2),
            fromfile=f"{device.device_id}:state-pre.json",
            tofile=f"{device.device_id}:state-post.json",
        )

    device.status = "contained"
    incident.status = "contained"

    action_row = ContainmentAction(
        action_id=f"ACT-{uuid.uuid4().hex[:8].upper()}",
        incident_id=incident_id,
        device_id=device.device_id,
        action_type=action_type,
        status="executed",
        executed_by=actor,
        pre_snapshot_id=snap.snapshot_id,
        pre_action_sha256=snap.sha256_hash,
        post_action_sha256=post_sha256,
        action_diff=action_diff,
        params_json=json.dumps(params),
        summary=summary,
    )
    db.add(action_row)
    db.flush()

    append_audit_log(
        db,
        actor=actor,
        role=role,
        action=f"CONTAINMENT_{action_type}",
        target=f"{device.device_id}/{incident_id}",
        outcome="success",
        details={
            "action_id": action_row.action_id,
            "pre_snapshot_id": snap.snapshot_id,
            "pre_action_sha256": snap.sha256_hash,
            "post_action_sha256": post_sha256,
        },
        commit=False,
    )
    db.commit()
    db.refresh(action_row)
    return action_to_dict(action_row)


def undo_containment_action(
    db: Session,
    *,
    action_id: str,
    actor: str,
    role: str,
) -> Dict[str, Any]:
    """One-step undo restoring the exact pre-action state and verifying SHA-256 integrity."""
    action_row = db.execute(select(ContainmentAction).where(ContainmentAction.action_id == action_id)).scalar_one_or_none()
    if not action_row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Containment action not found")
    if action_row.status == "undone":
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Action has already been restored/undone")

    device = db.execute(select(Device).where(Device.device_id == action_row.device_id)).scalar_one_or_none()
    snap = db.execute(select(DeviceSnapshot).where(DeviceSnapshot.snapshot_id == action_row.pre_snapshot_id)).scalar_one_or_none()
    if not device or not snap:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device or pre-action snapshot missing")

    restore_proof = restore_snapshot(db, device, snap)
    action_row.status = "undone"
    action_row.undone_by = actor
    action_row.undone_at = datetime.now(timezone.utc)
    action_row.restored_sha256 = restore_proof["restored_sha256"]
    action_row.sha256_verified = restore_proof["sha256_verified"]
    action_row.restore_diff = restore_proof["restore_diff"]

    device.status = "healthy"
    incident = db.execute(select(Incident).where(Incident.incident_id == action_row.incident_id)).scalar_one_or_none()
    if incident:
        incident.status = "restored"

    append_audit_log(
        db,
        actor=actor,
        role=role,
        action="ONE_STEP_UNDO_RESTORE",
        target=f"{device.device_id}/{action_row.action_id}",
        outcome="verified" if restore_proof["sha256_verified"] else "mismatch",
        details={
            "pre_action_sha256": restore_proof["pre_action_sha256"],
            "restored_sha256": restore_proof["restored_sha256"],
            "sha256_verified": restore_proof["sha256_verified"],
        },
        commit=False,
    )
    db.commit()
    db.refresh(action_row)
    return action_to_dict(action_row)
