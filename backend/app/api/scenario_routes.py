"""Scenario studio (10 attack + 10 legitimate) and public dataset capture replay endpoints."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.core.pipeline import ingest_scenario_batch
from app.db.database import get_db
from app.db.models import ScenarioRun, User
from app.schemas import DatasetReplayRequest
from app.security.auth import require_roles
from app.security.csrf import verify_csrf
from app.storage.audit import append_audit_log
from app.validation.dataset_adapters import DATASET_ADAPTERS, build_dataset_envelopes, list_datasets
from app.validation.scenarios import ALL_SCENARIOS, list_scenarios_metadata
from app.ws import broadcaster

router = APIRouter(prefix="/api/v1", tags=["scenarios"])

READ_ROLES = ("ADMIN", "RESPONDER", "ANALYST", "AUDITOR")
RUN_ROLES = ("ADMIN", "RESPONDER", "ANALYST")


@router.get("/scenarios")
def get_scenarios(
    _user: User = Depends(require_roles(READ_ROLES)),
    db: Session = Depends(get_db),
):
    recent = list(
        db.execute(select(ScenarioRun).order_by(desc(ScenarioRun.created_at)).limit(25)).scalars().all()
    )
    return {
        "scenarios": list_scenarios_metadata(),
        "recent_runs": [
            {
                "run_id": r.run_id,
                "scenario_id": r.scenario_id,
                "category": r.category,
                "name": r.name,
                "verdict": r.verdict,
                "events_ingested": r.events_ingested,
                "suppressed_count": r.suppressed_count,
                "scope_violations": r.scope_violations,
                "incidents_created": r.incidents_created,
                "incident_id": r.incident_id,
                "confidence_score": r.confidence_score,
                "created_at": r.created_at.isoformat(),
            }
            for r in recent
        ],
    }


@router.post("/scenarios/{scenario_id}/run")
async def run_scenario(
    request: Request,
    scenario_id: str,
    user: User = Depends(require_roles(RUN_ROLES)),
    db: Session = Depends(get_db),
):
    if getattr(request.state, "user_via_cookie", False):
        verify_csrf(request)
    spec = ALL_SCENARIOS.get(scenario_id.upper())
    if not spec:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Scenario '{scenario_id}' not found")

    envelopes = spec.builder(datetime.now(timezone.utc))
    batch_res = ingest_scenario_batch(
        db,
        envelopes,
        scenario_id=spec.scenario_id,
        scenario_title=spec.name,
    )
    inc = batch_res["incident"]
    ev_info = batch_res["evaluation"]

    if spec.category == "attack":
        if spec.expected_ticket_violation and ev_info["ticket_violation"]:
            verdict = "ESCALATED_TICKET_VIOLATION"
        elif inc:
            verdict = "DETECTED_CORRELATED_INCIDENT"
        else:
            verdict = "MISSED"
    else:
        verdict = "SUPPRESSED_CLEANLY" if not inc else "FALSE_POSITIVE"

    run = ScenarioRun(
        run_id=f"RUN-{uuid.uuid4().hex[:8].upper()}",
        scenario_id=spec.scenario_id,
        category=spec.category,
        name=spec.name,
        verdict=verdict,
        events_ingested=len(batch_res["events"]),
        suppressed_count=batch_res["suppressed_count"],
        scope_violations=batch_res["scope_violations"],
        incidents_created=1 if inc else 0,
        incident_id=inc["incident_id"] if inc else None,
        confidence_score=ev_info["confidence_score"],
        details_json=json.dumps(ev_info),
        executed_by=user.username,
    )
    db.add(run)
    append_audit_log(
        db,
        actor=user.username,
        role=user.role,
        action="SCENARIO_EXECUTED",
        target=spec.scenario_id,
        outcome=verdict,
        details={
            "run_id": run.run_id,
            "incident_id": run.incident_id,
            "confidence_score": run.confidence_score,
            "suppressed_count": run.suppressed_count,
            "scope_violations": run.scope_violations,
        },
        commit=False,
    )
    db.commit()

    for ev in batch_res["events"]:
        await broadcaster.broadcast("telemetry", ev)
    if inc:
        await broadcaster.broadcast("incident", inc)

    return {
        "run_id": run.run_id,
        "scenario": {
            "scenario_id": spec.scenario_id,
            "category": spec.category,
            "name": spec.name,
            "description": spec.description,
        },
        "verdict": verdict,
        "events_ingested": len(batch_res["events"]),
        "suppressed_count": batch_res["suppressed_count"],
        "scope_violations": batch_res["scope_violations"],
        "incidents_created": 1 if inc else 0,
        "evaluation": ev_info,
        "incident": inc,
        "events": batch_res["events"],
    }


@router.get("/datasets")
def get_datasets(_user: User = Depends(require_roles(READ_ROLES))):
    return {"datasets": list_datasets()}


@router.post("/datasets/replay")
async def replay_dataset(
    request: Request,
    payload: DatasetReplayRequest,
    user: User = Depends(require_roles(RUN_ROLES)),
    db: Session = Depends(get_db),
):
    if getattr(request.state, "user_via_cookie", False):
        verify_csrf(request)
    ds_id = payload.dataset_id
    meta = DATASET_ADAPTERS[ds_id]
    envelopes = build_dataset_envelopes(ds_id, datetime.now(timezone.utc))
    batch_res = ingest_scenario_batch(
        db,
        envelopes,
        scenario_id=f"DS-{ds_id}",
        scenario_title=meta["name"],
    )
    inc = batch_res["incident"]
    ev_info = batch_res["evaluation"]
    verdict = "DETECTED_REPLAY_CHAIN" if inc else "RECORDED_LOW_SIGNAL"

    run = ScenarioRun(
        run_id=f"REP-{uuid.uuid4().hex[:8].upper()}",
        scenario_id=ds_id,
        category="dataset",
        name=meta["name"],
        verdict=verdict,
        events_ingested=len(batch_res["events"]),
        suppressed_count=batch_res["suppressed_count"],
        scope_violations=batch_res["scope_violations"],
        incidents_created=1 if inc else 0,
        incident_id=inc["incident_id"] if inc else None,
        confidence_score=ev_info["confidence_score"],
        details_json=json.dumps(ev_info),
        executed_by=user.username,
    )
    db.add(run)
    append_audit_log(
        db,
        actor=user.username,
        role=user.role,
        action="DATASET_REPLAYED",
        target=ds_id,
        outcome=verdict,
        details={"run_id": run.run_id, "incident_id": run.incident_id},
        commit=False,
    )
    db.commit()

    for ev in batch_res["events"]:
        await broadcaster.broadcast("telemetry", ev)
    if inc:
        await broadcaster.broadcast("incident", inc)

    return {
        "run_id": run.run_id,
        "dataset_id": ds_id,
        "dataset_name": meta["name"],
        "verdict": verdict,
        "events_ingested": len(batch_res["events"]),
        "incidents_created": 1 if inc else 0,
        "evaluation": ev_info,
        "incident": inc,
        "events": batch_res["events"],
    }
