"""Allow-listed reversible containment and one-step undo endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.db.database import get_db
from app.db.models import ContainmentAction, User
from app.response.action_engine import ALLOW_LISTED_ACTIONS, action_to_dict, execute_reversible_action, undo_containment_action
from app.schemas import ExecuteActionRequest
from app.security.auth import require_roles
from app.security.csrf import verify_csrf
from app.ws import broadcaster

router = APIRouter(prefix="/api/v1/response", tags=["response"])

READ_ROLES = ("ADMIN", "RESPONDER", "ANALYST", "AUDITOR")
EXECUTE_ROLES = ("ADMIN", "RESPONDER")


@router.get("/actions")
def list_actions(
    incident_id: str | None = Query(default=None, max_length=64),
    _user: User = Depends(require_roles(READ_ROLES)),
    db: Session = Depends(get_db),
):
    stmt = select(ContainmentAction)
    if incident_id:
        stmt = stmt.where(ContainmentAction.incident_id == incident_id)
    stmt = stmt.order_by(desc(ContainmentAction.executed_at)).limit(100)
    rows = list(db.execute(stmt).scalars().all())
    return {
        "allow_listed_actions": sorted(ALLOW_LISTED_ACTIONS),
        "actions": [action_to_dict(r) for r in rows],
    }


@router.post("/execute")
async def execute_action(
    request: Request,
    payload: ExecuteActionRequest,
    user: User = Depends(require_roles(EXECUTE_ROLES)),
    db: Session = Depends(get_db),
):
    if getattr(request.state, "user_via_cookie", False):
        verify_csrf(request)
    result = execute_reversible_action(
        db,
        incident_id=payload.incident_id,
        action_type=payload.action_type,
        params=payload.params,
        actor=user.username,
        role=user.role,
    )
    await broadcaster.broadcast("containment", result)
    return result


@router.post("/{action_id}/undo")
async def undo_action(
    request: Request,
    action_id: str,
    user: User = Depends(require_roles(EXECUTE_ROLES)),
    db: Session = Depends(get_db),
):
    if getattr(request.state, "user_via_cookie", False):
        verify_csrf(request)
    result = undo_containment_action(
        db,
        action_id=action_id,
        actor=user.username,
        role=user.role,
    )
    await broadcaster.broadcast("undo_verified", result)
    return result
