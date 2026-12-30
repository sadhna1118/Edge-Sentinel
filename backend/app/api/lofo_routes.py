"""LOFO benchmark execution, retrieval, and CSV/JSON export endpoints."""

from __future__ import annotations

import json

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.db.database import get_db
from app.db.models import LofoRun, User
from app.schemas import LofoRunRequest
from app.security.auth import require_roles
from app.security.csrf import verify_csrf
from app.storage.audit import append_audit_log
from app.validation.lofo_evaluator import export_lofo_csv, run_lofo_evaluation

router = APIRouter(prefix="/api/v1/lofo", tags=["lofo"])

READ_ROLES = ("ADMIN", "RESPONDER", "ANALYST", "AUDITOR")
RUN_ROLES = ("ADMIN", "RESPONDER", "ANALYST")


@router.get("/latest")
def get_latest_lofo(
    _user: User = Depends(require_roles(READ_ROLES)),
    db: Session = Depends(get_db),
):
    row = db.execute(select(LofoRun).order_by(desc(LofoRun.created_at)).limit(1)).scalar_one_or_none()
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No LOFO benchmark run recorded yet")
    return json.loads(row.results_json)


@router.post("/run")
def trigger_lofo(
    request: Request,
    payload: LofoRunRequest,
    user: User = Depends(require_roles(RUN_ROLES)),
    db: Session = Depends(get_db),
):
    if getattr(request.state, "user_via_cookie", False):
        verify_csrf(request)
    results = run_lofo_evaluation(
        trials_per_scenario=payload.trials_per_scenario,
        seed=payload.seed,
    )
    row = LofoRun(
        run_id=results["run_id"],
        triggered_by=user.username,
        trials_per_scenario=payload.trials_per_scenario,
        duration_ms=results["duration_ms"],
        results_json=json.dumps(results),
    )
    db.add(row)
    append_audit_log(
        db,
        actor=user.username,
        role=user.role,
        action="LOFO_BENCHMARK_RUN",
        target=results["run_id"],
        outcome="success",
        details={
            "es_f1": results["summary"]["edgesentinel"]["f1_score"],
            "es_recall": results["summary"]["edgesentinel"]["recall"],
            "es_fpr": results["summary"]["edgesentinel"]["fpr"],
            "duration_ms": results["duration_ms"],
        },
        commit=False,
    )
    db.commit()
    return results


@router.get("/export")
def export_lofo(
    format: str = Query(default="json", pattern="^(json|csv)$"),
    _user: User = Depends(require_roles(READ_ROLES)),
    db: Session = Depends(get_db),
):
    row = db.execute(select(LofoRun).order_by(desc(LofoRun.created_at)).limit(1)).scalar_one_or_none()
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No LOFO run available to export")
    results = json.loads(row.results_json)
    if format == "csv":
        csv_text = export_lofo_csv(results)
        return Response(
            content=csv_text,
            media_type="text/csv",
            headers={"Content-Disposition": f'attachment; filename="edgesentinel-{row.run_id}.csv"'},
        )
    return Response(
        content=json.dumps(results, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="edgesentinel-{row.run_id}.json"'},
    )
