"""Sliding-window NetworkX temporal event graph chain detector & neural fusion scorer."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

import networkx as nx
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.core.explainability import (
    build_evidence_summary,
    infer_attack_stage,
    recommend_reversible_action,
    severity_from_confidence,
)
from app.core.neural_scorer import FEATURE_NAMES, NeuralChainScorer, get_default_neural_scorer
from app.db.models import TelemetryEvent

INCIDENT_THRESHOLD = 52.0
SLIDING_WINDOW_MINUTES = 45


@dataclass
class ChainEvaluation:
    is_incident: bool
    confidence_score: float
    structural_score: float
    neural_score: float
    features: List[float]
    planes: List[str]
    attack_stage: str
    severity: str
    evidence_chain: List[Dict[str, Any]]
    evidence_summary: str
    graph_data: Dict[str, Any]
    score_breakdown: Dict[str, Any]
    recommended_action: str
    recommended_action_params: Dict[str, Any]
    ticket_violation: bool
    ticket_id: Optional[str]
    config_diff: str
    primary_device_id: str
    primary_actor_id: str


def _ensure_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def extract_chain_features(events: List[Dict[str, Any]]) -> tuple[List[float], Dict[str, Any]]:
    """Extract 12 purely structural multi-plane behavioral features from a chain of events."""
    if not events:
        return [0.0] * len(FEATURE_NAMES), {}

    ordered = sorted(events, key=lambda e: e["timestamp"])
    non_ticket = [e for e in ordered if e.get("plane") != "ticket"]
    if not non_ticket:
        return [0.0] * len(FEATURE_NAMES), {}

    planes = {e["plane"] for e in non_ticket}
    # Group tunnel+routing cleanly into distinct observable planes capped at 4
    effective_planes = len(planes)
    plane_diversity_norm = min(1.0, effective_planes / 4.0)
    event_density_norm = min(1.0, len(non_ticket) / 6.0)

    scores = [float(e.get("anomaly_score", 0.0)) for e in non_ticket]
    mean_anomaly = sum(scores) / len(scores)
    max_anomaly = max(scores)

    sensitive_count = 0
    unticketed_sensitive = 0
    suppressed_count = 0
    ticket_violation = 0.0
    novel_tunnel_or_route = 0.0
    egress_exfil = 0.0
    config_risk = 0.0
    auth_novelty = 0.0

    for e in non_ticket:
        attrs = e.get("attributes", {})
        t_status = e.get("ticket_status", "none")
        sc = float(e.get("anomaly_score", 0.0))
        plane = e.get("plane", "")
        etype = str(e.get("event_type", "")).lower()

        if t_status == "suppressed":
            suppressed_count += 1
        if t_status == "scope_violation":
            ticket_violation = 1.0

        is_sens = bool(attrs.get("is_sensitive", False)) or sc >= 0.55
        if is_sens:
            sensitive_count += 1
            if t_status != "suppressed":
                unticketed_sensitive += 1

        if plane == "tunnel" or attrs.get("novel_tunnel"):
            novel_tunnel_or_route = max(novel_tunnel_or_route, 0.9 if t_status != "suppressed" else 0.15)
        if plane == "routing" and (attrs.get("origin_changed") or attrs.get("novel_peer") or abs(float(attrs.get("metric_delta", 0.0))) >= 400):
            novel_tunnel_or_route = max(novel_tunnel_or_route, 0.95 if t_status != "suppressed" else 0.15)

        if plane == "flow":
            bytes_out = float(attrs.get("bytes_out", 0.0))
            exf = min(1.0, bytes_out / 120_000_000.0)
            if float(attrs.get("beacon_regularity", 0.0)) >= 0.75:
                exf = max(exf, 0.85)
            if float(attrs.get("dns_entropy", 0.0)) >= 3.8:
                exf = max(exf, 0.82)
            if "exfil" in etype or "staging" in etype:
                exf = max(exf, 0.88)
            if t_status == "suppressed":
                exf *= 0.15
            egress_exfil = max(egress_exfil, exf)

        if plane == "config":
            c_risk = sc if t_status != "suppressed" else sc * 0.25
            if attrs.get("config_drift"):
                c_risk = max(c_risk, 0.65)
            config_risk = max(config_risk, min(1.0, c_risk))

        if plane == "auth":
            a_nov = 0.0
            if attrs.get("unusual_path"):
                a_nov += 0.35
            if attrs.get("reused_credential"):
                a_nov += 0.40
            if attrs.get("off_hours"):
                a_nov += 0.20
            if "lateral" in etype or "pivot" in etype or "privilege" in etype:
                a_nov += 0.45
            if t_status == "suppressed":
                a_nov *= 0.18
            auth_novelty = max(auth_novelty, min(1.0, a_nov + (sc * 0.25)))

    unticketed_sensitive_ratio = (
        unticketed_sensitive / max(1, len(non_ticket)) if sensitive_count > 0 else 0.0
    )
    suppressed_ratio = suppressed_count / len(non_ticket)

    first_ts = ordered[0]["timestamp"]
    last_ts = ordered[-1]["timestamp"]
    if isinstance(first_ts, str):
        first_ts = datetime.fromisoformat(first_ts.replace("Z", "+00:00"))
    if isinstance(last_ts, str):
        last_ts = datetime.fromisoformat(last_ts.replace("Z", "+00:00"))
    span_minutes = max(0.0, (_ensure_utc(last_ts) - _ensure_utc(first_ts)).total_seconds() / 60.0)
    tightness = max(0.05, min(1.0, 1.0 - (span_minutes / 90.0)))

    features = [
        round(plane_diversity_norm, 4),
        round(event_density_norm, 4),
        round(mean_anomaly, 4),
        round(max_anomaly, 4),
        round(unticketed_sensitive_ratio, 4),
        round(ticket_violation, 4),
        round(suppressed_ratio, 4),
        round(novel_tunnel_or_route, 4),
        round(egress_exfil, 4),
        round(config_risk, 4),
        round(auth_novelty, 4),
        round(tightness, 4),
    ]
    meta = {
        "effective_planes": effective_planes,
        "plane_names": sorted(planes),
        "suppressed_count": suppressed_count,
        "total_events": len(non_ticket),
        "span_minutes": round(span_minutes, 2),
        "unticketed_sensitive_count": unticketed_sensitive,
        "ticket_violation": bool(ticket_violation > 0.5),
    }
    return features, meta


def compute_structural_score(features: List[float], meta: Dict[str, Any]) -> tuple[float, Dict[str, float]]:
    """Transparent structural multi-plane chain score (0-100)."""
    (
        plane_div,
        density,
        mean_a,
        max_a,
        untick_ratio,
        t_viol,
        supp_ratio,
        novel_tr,
        egress,
        cfg_risk,
        auth_nov,
        tight,
    ) = features

    # Suppress cleanly if the entire chain is ticket-explained and zero scope violation
    if supp_ratio >= 0.75 and t_viol < 0.5:
        raw_total = max(4.0, (mean_a * 22.0) + (plane_div * 6.0))
        return round(raw_total, 2), {
            "plane_correlation_pts": round(plane_div * 6.0, 2),
            "baseline_anomaly_pts": round(mean_a * 22.0, 2),
            "ticket_suppression_pts": -28.0,
            "ticket_violation_bonus": 0.0,
            "tunnel_route_pts": 0.0,
            "egress_config_pts": 0.0,
            "auth_novelty_pts": 0.0,
        }

    # One odd event is a weak signal; multi-plane correlation multiplies significance
    plane_pts = plane_div * 24.0 + (6.0 if meta.get("effective_planes", 0) >= 3 else 0.0)
    anomaly_pts = (mean_a * 16.0) + (max_a * 12.0)
    untick_pts = untick_ratio * 14.0
    viol_bonus = 22.0 if t_viol > 0.5 else 0.0
    tunnel_route_pts = novel_tr * 14.0
    egress_cfg_pts = max(egress, cfg_risk) * 12.0
    auth_pts = auth_nov * 8.0
    density_bonus = density * 5.0 + tight * 3.0
    supp_penalty = supp_ratio * 34.0 if t_viol < 0.5 else 0.0

    # Single-plane single-event dampening ("one odd event is a weak signal")
    chain_factor = 0.55 if meta.get("total_events", 0) <= 1 and t_viol < 0.5 else 1.0
    total = (
        plane_pts
        + anomaly_pts
        + untick_pts
        + viol_bonus
        + tunnel_route_pts
        + egress_cfg_pts
        + auth_pts
        + density_bonus
        - supp_penalty
    ) * chain_factor

    total = max(0.0, min(100.0, total))
    return round(total, 2), {
        "plane_correlation_pts": round(plane_pts, 2),
        "baseline_anomaly_pts": round(anomaly_pts, 2),
        "unticketed_exposure_pts": round(untick_pts, 2),
        "ticket_violation_bonus": round(viol_bonus, 2),
        "ticket_suppression_pts": round(-supp_penalty, 2),
        "tunnel_route_pts": round(tunnel_route_pts, 2),
        "egress_config_pts": round(egress_cfg_pts, 2),
        "auth_novelty_pts": round(auth_pts, 2),
    }


def build_temporal_graph(ordered_events: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Construct a NetworkX DiGraph of linked temporal events and export React Flow JSON."""
    G = nx.DiGraph()
    node_list: List[Dict[str, Any]] = []
    edge_list: List[Dict[str, Any]] = []

    for idx, ev in enumerate(ordered_events):
        nid = ev["event_id"]
        G.add_node(nid, **ev)
        node_list.append(
            {
                "id": nid,
                "type": "evidenceNode",
                "position": {"x": idx * 270 + 20, "y": 110 + (idx % 2) * 30},
                "data": {
                    "event_id": nid,
                    "step": idx + 1,
                    "plane": ev["plane"],
                    "event_type": ev["event_type"],
                    "device_id": ev["device_id"],
                    "actor_id": ev["actor_id"],
                    "timestamp": ev["timestamp"].isoformat() if isinstance(ev["timestamp"], datetime) else ev["timestamp"],
                    "anomaly_score": round(float(ev.get("anomaly_score", 0.0)) * 100.0, 1),
                    "ticket_status": ev.get("ticket_status", "none"),
                    "ticket_id": ev.get("ticket_id"),
                    "summary": ev.get("summary", ""),
                    "vendor": ev.get("vendor", ""),
                },
            }
        )

    for i in range(len(ordered_events) - 1):
        src = ordered_events[i]
        dst = ordered_events[i + 1]
        t1 = src["timestamp"]
        t2 = dst["timestamp"]
        if isinstance(t1, str):
            t1 = datetime.fromisoformat(t1.replace("Z", "+00:00"))
        if isinstance(t2, str):
            t2 = datetime.fromisoformat(t2.replace("Z", "+00:00"))
        dt_sec = max(0, int((_ensure_utc(t2) - _ensure_utc(t1)).total_seconds()))
        relation = (
            "lateral_pivot"
            if src["device_id"] != dst["device_id"]
            else f"{src['plane']}→{dst['plane']}"
        )
        G.add_edge(src["event_id"], dst["event_id"], relation=relation, dt_seconds=dt_sec)
        edge_list.append(
            {
                "id": f"e-{src['event_id']}-{dst['event_id']}",
                "source": src["event_id"],
                "target": dst["event_id"],
                "label": f"{relation} (+{dt_sec}s)",
                "animated": dst.get("anomaly_score", 0.0) >= 0.45 or dst.get("ticket_status") == "scope_violation",
            }
        )

    return {
        "nodes": node_list,
        "edges": edge_list,
        "node_count": G.number_of_nodes(),
        "edge_count": G.number_of_edges(),
        "is_dag": nx.is_directed_acyclic_graph(G),
    }


def evaluate_event_chain(
    events: List[Dict[str, Any]],
    *,
    scorer: Optional[NeuralChainScorer] = None,
    threshold: float = INCIDENT_THRESHOLD,
) -> ChainEvaluation:
    """Score a correlated sequence of normalized events into an incident decision."""
    non_ticket = sorted(
        [e for e in events if e.get("plane") != "ticket"],
        key=lambda e: e["timestamp"],
    )
    active_scorer = scorer or get_default_neural_scorer()
    features, meta = extract_chain_features(non_ticket)
    structural_score, breakdown = compute_structural_score(features, meta)
    neural_prob = active_scorer.predict_proba(features)
    neural_score = round(neural_prob * 100.0, 2)

    # Ticket-suppression guard: if ticket explains the entire chain with zero violations, cap fusion
    if meta.get("suppressed_count", 0) >= max(1, len(non_ticket) - 1) and not meta.get("ticket_violation", False):
        confidence = round(structural_score * 0.72 + neural_score * 0.28, 2)
        confidence = min(confidence, 38.0)
    else:
        confidence = round(structural_score * 0.62 + neural_score * 0.38, 2)

    if meta.get("ticket_violation", False):
        confidence = round(max(confidence, 78.0), 2)

    planes = sorted({e["plane"] for e in non_ticket})
    event_types = [e["event_type"] for e in non_ticket]
    attrs_list = [e.get("attributes", {}) for e in non_ticket]
    ticket_id = next((e.get("ticket_id") for e in non_ticket if e.get("ticket_id")), None)
    diff_parts = [str(a.get("diff") or "") for a in attrs_list if a.get("diff")]
    config_diff = "\n\n".join(diff_parts)

    rec_action, rec_params = recommend_reversible_action(planes, event_types, attrs_list)
    stage = infer_attack_stage(planes, event_types, bool(meta.get("ticket_violation", False)))
    graph_data = build_temporal_graph(non_ticket)

    evidence_chain = [
        {
            "event_id": e["event_id"],
            "timestamp": e["timestamp"].isoformat() if isinstance(e["timestamp"], datetime) else e["timestamp"],
            "plane": e["plane"],
            "event_type": e["event_type"],
            "device_id": e["device_id"],
            "actor_id": e["actor_id"],
            "vendor": e.get("vendor", ""),
            "anomaly_score": round(float(e.get("anomaly_score", 0.0)), 4),
            "baseline_deviation": round(float(e.get("baseline_deviation", 0.0)), 4),
            "ticket_status": e.get("ticket_status", "none"),
            "ticket_id": e.get("ticket_id"),
            "scope_tag": e.get("scope_tag", "general"),
            "summary": e.get("summary", ""),
        }
        for e in non_ticket
    ]

    primary_device = non_ticket[-1]["device_id"] if non_ticket else "unknown-device"
    # Prefer non-data-plane human/service actor for attribution
    human_actors = [e["actor_id"] for e in non_ticket if e["actor_id"] not in {"data-plane", "frr-bgpd"}]
    primary_actor = human_actors[0] if human_actors else (non_ticket[0]["actor_id"] if non_ticket else "unknown-actor")

    full_breakdown = {
        **breakdown,
        "structural_score": structural_score,
        "neural_score": neural_score,
        "neural_weight": 0.38,
        "structural_weight": 0.62,
        "final_confidence": confidence,
        "features": {name: val for name, val in zip(FEATURE_NAMES, features)},
    }

    return ChainEvaluation(
        is_incident=confidence >= threshold,
        confidence_score=confidence,
        structural_score=structural_score,
        neural_score=neural_score,
        features=features,
        planes=planes,
        attack_stage=stage,
        severity=severity_from_confidence(confidence),
        evidence_chain=evidence_chain,
        evidence_summary=build_evidence_summary(non_ticket),
        graph_data=graph_data,
        score_breakdown=full_breakdown,
        recommended_action=rec_action,
        recommended_action_params=rec_params,
        ticket_violation=bool(meta.get("ticket_violation", False)),
        ticket_id=ticket_id,
        config_diff=config_diff,
        primary_device_id=primary_device,
        primary_actor_id=primary_actor,
    )


def fetch_window_events(
    db: Session,
    device_id: str,
    anchor_time: datetime,
    scenario_tag: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Fetch recent events in the sliding correlation window for a device or scenario."""
    if scenario_tag:
        stmt = (
            select(TelemetryEvent)
            .where(TelemetryEvent.scenario_tag == scenario_tag, TelemetryEvent.plane != "ticket")
            .order_by(TelemetryEvent.timestamp.asc())
        )
    else:
        win_start = _ensure_utc(anchor_time) - timedelta(minutes=SLIDING_WINDOW_MINUTES)
        win_end = _ensure_utc(anchor_time) + timedelta(minutes=5)
        stmt = (
            select(TelemetryEvent)
            .where(
                TelemetryEvent.device_id == device_id,
                TelemetryEvent.plane != "ticket",
                TelemetryEvent.timestamp >= win_start,
                TelemetryEvent.timestamp <= win_end,
            )
            .order_by(desc(TelemetryEvent.timestamp))
            .limit(20)
        )
    rows = list(db.execute(stmt).scalars().all())
    rows.sort(key=lambda r: r.timestamp)
    return [
        {
            "event_id": r.event_id,
            "timestamp": _ensure_utc(r.timestamp),
            "plane": r.plane,
            "event_type": r.event_type,
            "device_id": r.device_id,
            "actor_id": r.actor_id,
            "vendor": r.vendor,
            "anomaly_score": r.anomaly_score,
            "baseline_deviation": r.baseline_deviation,
            "ticket_status": r.ticket_status,
            "ticket_id": r.ticket_id,
            "scope_tag": r.scope_tag,
            "summary": r.summary,
            "attributes": json.loads(r.attributes_json or "{}"),
        }
        for r in rows
    ]
