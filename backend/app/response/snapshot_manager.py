"""Cryptographic state snapshot & one-step undo restoration with SHA-256 verification."""

from __future__ import annotations

import difflib
import hashlib
import json
import uuid
from typing import Optional

from sqlalchemy.orm import Session

from app.db.models import Device, DeviceSnapshot
from app.response.emulator import canonical_state_json, get_device_state, save_device_state


def compute_unified_diff(before_text: str, after_text: str, fromfile: str, tofile: str) -> str:
    diff_lines = difflib.unified_diff(
        before_text.splitlines(),
        after_text.splitlines(),
        fromfile=fromfile,
        tofile=tofile,
        lineterm="",
    )
    return "\n".join(diff_lines)


def create_snapshot(
    db: Session,
    device: Device,
    *,
    label: str,
    created_by: str,
    incident_id: Optional[str] = None,
) -> DeviceSnapshot:
    state = get_device_state(device)
    canon = canonical_state_json(state)
    sha256_hash = hashlib.sha256(canon.encode("utf-8")).hexdigest()
    snap = DeviceSnapshot(
        snapshot_id=f"SNAP-{uuid.uuid4().hex[:10].upper()}",
        device_id=device.device_id,
        incident_id=incident_id,
        label=label[:128],
        state_json=canon,
        running_config=state.get("running_config", ""),
        sha256_hash=sha256_hash,
        created_by=created_by,
    )
    db.add(snap)
    db.flush()
    return snap


def restore_snapshot(
    db: Session,
    device: Device,
    snapshot: DeviceSnapshot,
) -> dict:
    """Restore device strictly from snapshot and verify restored_sha256 == pre_action_sha256."""
    current_state = get_device_state(device)
    pre_restore_config = current_state.get("running_config", "")

    target_state = json.loads(snapshot.state_json)
    restored_sha256 = save_device_state(device, target_state)
    verified = restored_sha256 == snapshot.sha256_hash

    restore_diff = compute_unified_diff(
        pre_restore_config,
        target_state.get("running_config", ""),
        fromfile=f"{device.device_id}:contained",
        tofile=f"{device.device_id}:restored-{snapshot.snapshot_id}",
    )
    if not restore_diff:
        # State change may be tunnel/route/session level rather than config lines
        restore_diff = compute_unified_diff(
            json.dumps(current_state, sort_keys=True, indent=2),
            json.dumps(target_state, sort_keys=True, indent=2),
            fromfile=f"{device.device_id}:state-contained.json",
            tofile=f"{device.device_id}:state-restored.json",
        )

    db.flush()
    return {
        "pre_action_sha256": snapshot.sha256_hash,
        "restored_sha256": restored_sha256,
        "sha256_verified": verified,
        "restore_diff": restore_diff,
    }
