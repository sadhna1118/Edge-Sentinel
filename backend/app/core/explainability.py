"""Explainability builder producing operator-ready decisions and score breakdowns."""

from __future__ import annotations

from typing import Any, Dict, List


def infer_attack_stage(planes: List[str], event_types: List[str], ticket_violation: bool) -> str:
    pset = set(planes)
    joined = " ".join(event_types).lower()
    if "exfiltration" in joined or "data_staging" in joined or "dns_tunneling" in joined:
        return "Exfiltration & Covert Egress"
    if "hijack" in joined or "poison" in joined:
        return "Route Control-Plane Hijack"
    if "firmware" in joined or "c2_beacon" in joined:
        return "Persistence & C2 Beaconing"
    if "lateral" in joined or "pivot" in joined:
        return "Cross-Device Lateral Pivot"
    if ticket_violation:
        return "Authorized-Ticket Scope Abuse"
    if {"auth", "config", "tunnel"}.issubset(pset) or "tunnel" in pset:
        return "Covert Tunnel Establishment"
    if {"auth", "config"}.issubset(pset):
        return "Unauthorized Configuration Tampering"
    if "routing" in pset:
        return "Routing Plane Manipulation"
    return "Multi-Plane Suspicious Activity"


def recommend_reversible_action(
    planes: List[str],
    event_types: List[str],
    attributes_list: List[Dict[str, Any]],
) -> tuple[str, Dict[str, Any]]:
    """Select the single highest-precision allow-listed reversible containment action."""
    joined = " ".join(event_types).lower()

    for attrs in attributes_list:
        tunnel_name = attrs.get("tunnel_name")
        if tunnel_name and (attrs.get("novel_tunnel") or "tunnel" in planes):
            return "CLOSE_ROGUE_TUNNEL", {"tunnel_name": str(tunnel_name)}

    for attrs in attributes_list:
        prefix = attrs.get("prefix")
        if prefix and ("routing" in planes or "hijack" in joined or "poison" in joined):
            return "REVERT_ROUTE_UPDATE", {
                "prefix": str(prefix),
                "protocol": str(attrs.get("protocol") or "BGP"),
            }

    if "config" in planes or "diff" in joined or "acl" in joined or "firmware" in joined:
        return "ROLLBACK_CONFIG", {"target": "baseline"}

    for attrs in attributes_list:
        sess = attrs.get("session_id")
        if sess:
            return "TERMINATE_ADMIN_SESSION", {"session_id": str(sess)}

    if "lateral" in joined or "auth" in planes:
        return "TERMINATE_ADMIN_SESSION", {"session_id": "latest-suspicious"}

    return "ROLLBACK_CONFIG", {"target": "baseline"}


def build_evidence_summary(ordered_events: List[Dict[str, Any]]) -> str:
    label_map = {
        "auth": "login",
        "config": "config diff",
        "tunnel": "tunnel",
        "routing": "routing update",
        "flow": "flows",
    }
    labels: List[str] = []
    for ev in ordered_events:
        lbl = label_map.get(ev.get("plane", ""), ev.get("plane", "event"))
        if not labels or labels[-1] != lbl:
            labels.append(lbl)
    return " → ".join(labels) if labels else "event"


def severity_from_confidence(confidence: float) -> str:
    if confidence >= 82.0:
        return "critical"
    if confidence >= 65.0:
        return "high"
    if confidence >= 48.0:
        return "medium"
    return "low"
