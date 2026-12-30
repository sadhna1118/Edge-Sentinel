"""Ticket-aware false-alert suppression and Ticket-Piggybacking scope-violation detector."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.collector.normalizer import NormalizedEvent
from app.db.models import ChangeTicket

SENSITIVE_SCOPES: Set[str] = {
    "wireguard_tunnel",
    "ipsec_tunnel",
    "ssh_key",
    "backdoor_user",
    "local_user",
    "bgp_prefix",
    "ospf_metric",
    "acl_tamper",
    "firmware_tamper",
    "egress_exfiltration",
    "c2_beacon",
    "dns_tunneling",
}

TEAM_MEMBERS: Dict[str, Set[str]] = {
    "netops": {"sadhna.netops", "netops-admin", "oncall-sre", "svc-oxidized", "svc-automation"},
    "secops": {"responder.secops", "netops-admin", "oncall-sre"},
    "sre": {"oncall-sre", "sadhna.netops", "responder.secops"},
    "automation": {"svc-oxidized", "svc-automation", "netops-admin"},
}

# Scopes inherently allowed as side-effects of an approved ticket (e.g., admin SSH login & normal flow verification)
CONTEXT_SCOPES: Set[str] = {"admin_access", "admin_login_success", "network_flow", "general", "config_backup"}


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _actor_matches_ticket(actor_id: str, ticket: ChangeTicket) -> bool:
    if actor_id == ticket.actor_id:
        return True
    team_actors = TEAM_MEMBERS.get(ticket.team.lower(), set())
    if actor_id in team_actors and ticket.actor_id in team_actors:
        return True
    if actor_id in {"data-plane", "frr-bgpd"}:
        return True
    return False


def _scope_matches(scope_tag: str, allowed_scopes: Set[str]) -> bool:
    normalized = scope_tag.strip().lower()
    if normalized in allowed_scopes:
        return True
    if "all_maintenance" in allowed_scopes and normalized not in {"backdoor_user", "c2_beacon", "dns_tunneling"}:
        return True
    # Allow closely related sub-scopes explicitly grouped by change type
    synonyms = {
        "acl_change": {"acl_change", "bulk_acl_policy", "emergency_recovery", "dr_cutover", "onboarding"},
        "firmware_upgrade": {"firmware_upgrade", "emergency_recovery"},
        "wireguard_tunnel": {"planned_vpn_tunnel", "wireguard_tunnel"},
        "ipsec_tunnel": {"planned_vpn_tunnel", "ipsec_tunnel"},
        "bgp_prefix": {"bgp_maintenance", "dr_cutover", "bgp_prefix"},
        "ospf_metric": {"bgp_maintenance", "dr_cutover", "ospf_metric"},
    }
    if normalized in synonyms and allowed_scopes.intersection(synonyms[normalized]):
        return True
    return False


def evaluate_ticket_context(
    db: Session,
    event: NormalizedEvent,
    base_score: float,
) -> Dict[str, Any]:
    """Check active approved tickets for suppression vs TICKET_SCOPE_VIOLATION piggybacking."""
    if event.plane == "ticket":
        return {
            "ticket_id": event.ticket_id,
            "ticket_status": "suppressed",
            "adjusted_score": 0.0,
            "flag": None,
            "reason": "Change ticket metadata event",
        }

    stmt = select(ChangeTicket).where(
        ChangeTicket.device_id == event.device_id,
        ChangeTicket.status == "approved",
    )
    candidates: List[ChangeTicket] = list(db.execute(stmt).scalars().all())
    ev_ts = _ensure_utc(event.timestamp)

    matching_ticket: Optional[ChangeTicket] = None
    for t in candidates:
        win_start = _ensure_utc(t.window_start)
        win_end = _ensure_utc(t.window_end)
        if not (win_start <= ev_ts <= win_end):
            continue
        if event.ticket_id and event.ticket_id == t.ticket_id:
            matching_ticket = t
            break
        if _actor_matches_ticket(event.actor_id, t):
            matching_ticket = t
            break

    # If the event explicitly cites an unapproved/unknown ticket ID, escalate slightly
    if matching_ticket is None:
        return {
            "ticket_id": event.ticket_id,
            "ticket_status": "none",
            "adjusted_score": round(base_score, 4),
            "flag": None,
            "reason": "No matching approved change ticket in active window",
        }

    allowed_scopes = {s.strip().lower() for s in json.loads(matching_ticket.allowed_scopes_json)}
    scope = event.scope_tag.strip().lower()

    if _scope_matches(scope, allowed_scopes) or (scope in CONTEXT_SCOPES and not event.attributes.get("is_sensitive", False)):
        suppressed_score = round(base_score * 0.14, 4)
        return {
            "ticket_id": matching_ticket.ticket_id,
            "ticket_status": "suppressed",
            "adjusted_score": suppressed_score,
            "flag": "TICKET_SUPPRESSED",
            "reason": f"Matches approved ticket {matching_ticket.ticket_id} (allowed: {', '.join(sorted(allowed_scopes))})",
        }

    # Anti-abuse: Ticket-Piggybacking Detection!
    if scope in SENSITIVE_SCOPES or event.attributes.get("is_sensitive", False):
        amplified_score = round(min(1.0, max(base_score, 0.72) * 1.32), 4)
        return {
            "ticket_id": matching_ticket.ticket_id,
            "ticket_status": "scope_violation",
            "adjusted_score": amplified_score,
            "flag": "TICKET_SCOPE_VIOLATION",
            "reason": (
                f"TICKET_SCOPE_VIOLATION: actor '{event.actor_id}' used approved ticket "
                f"{matching_ticket.ticket_id} (allowed: {', '.join(sorted(allowed_scopes))}) "
                f"to perform out-of-scope action '{scope}'"
            ),
        }

    # Mildly outside scope but non-sensitive context (e.g., admin login check during maintenance)
    if scope in {"admin_login_failed"}:
        return {
            "ticket_id": matching_ticket.ticket_id,
            "ticket_status": "none",
            "adjusted_score": round(base_score * 0.7, 4),
            "flag": None,
            "reason": f"Auth retry inside ticket {matching_ticket.ticket_id} window",
        }

    suppressed_score = round(base_score * 0.25, 4)
    return {
        "ticket_id": matching_ticket.ticket_id,
        "ticket_status": "suppressed",
        "adjusted_score": suppressed_score,
        "flag": "TICKET_SUPPRESSED",
        "reason": f"Benign supporting telemetry under ticket {matching_ticket.ticket_id}",
    }
