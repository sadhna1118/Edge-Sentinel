"""Unified ingestion pipeline: collect -> normalize -> baseline -> ticket -> chain -> persist."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.collector.base import RawEnvelope
from app.collector.normalizer import NormalizedEvent
from app.collector.registry import default_registry
from app.core.baseline_engine import evaluate_and_update_baseline
from app.core.chain_detector import ChainEvaluation, evaluate_event_chain, fetch_window_events
from app.core.ticket_suppressor import evaluate_ticket_context
from app.db.models import ChangeTicket, Device, Incident, TelemetryEvent
from app.db.storage_adapters import get_storage_adapter
from app.response.emulator import apply_config_mutation_from_diff, canonical_state_hash, get_device_state, save_device_state


def _ensure_ticket_persisted(db: Session, event: NormalizedEvent) -> None:
    if event.plane != "ticket":
        return
    attrs = event.attributes
    ticket_id = str(attrs.get("ticket_id") or event.ticket_id or "")
    if not ticket_id:
        return
    existing = db.execute(select(ChangeTicket).where(ChangeTicket.ticket_id == ticket_id)).scalar_one_or_none()
    if existing:
        return
    win_start_raw = str(attrs.get("window_start") or event.timestamp.isoformat())
    win_end_raw = str(attrs.get("window_end") or event.timestamp.isoformat())
    win_start = datetime.fromisoformat(win_start_raw.replace("Z", "+00:00"))
    win_end = datetime.fromisoformat(win_end_raw.replace("Z", "+00:00"))
    if win_start.tzinfo is None:
        win_start = win_start.replace(tzinfo=timezone.utc)
    if win_end.tzinfo is None:
        win_end = win_end.replace(tzinfo=timezone.utc)

    ticket = ChangeTicket(
        ticket_id=ticket_id,
        title=str(attrs.get("title") or ticket_id)[:200],
        device_id=event.device_id,
        actor_id=event.actor_id,
        team=str(attrs.get("team") or "netops"),
        allowed_scopes_json=json.dumps(attrs.get("allowed_scopes") or ["general"]),
        status=str(attrs.get("status") or "approved"),
        window_start=win_start.astimezone(timezone.utc),
        window_end=win_end.astimezone(timezone.utc),
        description=str(attrs.get("description") or ""),
    )
    db.add(ticket)
    db.flush()


def _sync_device_telemetry_side_effects(db: Session, event: NormalizedEvent) -> None:
    """Reflect simulated tunnel/route/session/config state on the sandboxed emulated device."""
    device = db.execute(select(Device).where(Device.device_id == event.device_id)).scalar_one_or_none()
    if not device:
        return
    state = get_device_state(device)
    changed = False

    if event.plane == "tunnel":
        t_name = str(event.attributes.get("tunnel_name") or "")
        if t_name and not any(t.get("name") == t_name for t in state.get("tunnels", [])):
            state.setdefault("tunnels", []).append(
                {
                    "name": t_name,
                    "type": str(event.attributes.get("tunnel_type") or "wireguard"),
                    "peer": str(event.attributes.get("dst_ip") or "198.51.100.77"),
                    "status": "up",
                    "authorized": event.ticket_status == "suppressed" if hasattr(event, "ticket_status") else False,
                }
            )
            changed = True

    if event.plane == "routing":
        prefix = str(event.attributes.get("prefix") or "")
        if prefix and event.attributes.get("origin_changed"):
            state.setdefault("routes", []).append(
                {
                    "prefix": prefix,
                    "protocol": str(event.attributes.get("protocol") or "BGP"),
                    "next_hop": str(event.attributes.get("next_hop") or "203.0.113.99"),
                    "peer_asn": str(event.attributes.get("peer_asn") or "65509"),
                    "baseline": False,
                }
            )
            changed = True

    if event.plane == "auth":
        sess_id = str(event.attributes.get("session_id") or "")
        if sess_id and not any(s.get("session_id") == sess_id for s in state.get("sessions", [])):
            state.setdefault("sessions", []).append(
                {
                    "session_id": sess_id,
                    "actor": event.actor_id,
                    "src_ip": str(event.attributes.get("src_ip") or "198.51.100.24"),
                    "method": str(event.attributes.get("auth_method") or "ssh-key"),
                    "suspicious": bool(event.attributes.get("unusual_path") or event.attributes.get("reused_credential")),
                }
            )
            changed = True

    if event.plane == "config":
        diff_text = str(event.attributes.get("diff") or "")
        if diff_text:
            state["running_config"] = apply_config_mutation_from_diff(state.get("running_config", ""), diff_text)
            changed = True

    if changed:
        save_device_state(device, state)
        db.flush()


def ingest_envelope(
    db: Session,
    envelope: RawEnvelope,
    *,
    scenario_tag: Optional[str] = None,
    evaluate_chain: bool = True,
    update_baseline: bool = True,
    seq_nonce: str = "",
) -> Dict[str, Any]:
    """Parse, normalize, baseline-score, ticket-evaluate, and persist a single envelope."""
    norm = default_registry.parse_and_normalize(
        envelope,
        event_seq_nonce=seq_nonce or uuid.uuid4().hex[:8],
    )
    if scenario_tag:
        norm.scenario_tag = scenario_tag

    _ensure_ticket_persisted(db, norm)

    baseline_res = evaluate_and_update_baseline(db, norm, update_on_benign=update_baseline)
    ticket_res = evaluate_ticket_context(db, norm, baseline_res["b_eff"])

    row = TelemetryEvent(
        event_id=norm.event_id,
        timestamp=norm.timestamp,
        original_timestamp=norm.original_timestamp,
        clock_skew_seconds=norm.clock_skew_seconds,
        parser_name=norm.parser_name,
        vendor=norm.vendor,
        plane=norm.plane,
        device_id=norm.device_id,
        actor_id=norm.actor_id,
        event_type=norm.event_type,
        severity_hint=norm.severity_hint,
        baseline_deviation=baseline_res["b_eff"],
        anomaly_score=ticket_res["adjusted_score"],
        ticket_id=ticket_res["ticket_id"],
        ticket_status=ticket_res["ticket_status"],
        scope_tag=norm.scope_tag,
        summary=norm.summary,
        scenario_tag=norm.scenario_tag,
        raw_excerpt=norm.raw_excerpt,
        attributes_json=json.dumps(norm.attributes, default=str),
    )
    db.add(row)
    db.flush()

    if norm.plane != "ticket":
        _sync_device_telemetry_side_effects(db, norm)

    adapter = get_storage_adapter()
    event_dict = {
        "event_id": row.event_id,
        "timestamp": row.timestamp.isoformat(),
        "parser_name": row.parser_name,
        "vendor": row.vendor,
        "plane": row.plane,
        "device_id": row.device_id,
        "actor_id": row.actor_id,
        "event_type": row.event_type,
        "baseline_deviation": row.baseline_deviation,
        "anomaly_score": row.anomaly_score,
        "ticket_id": row.ticket_id,
        "ticket_status": row.ticket_status,
        "ticket_reason": ticket_res["reason"],
        "ticket_flag": ticket_res["flag"],
        "scope_tag": row.scope_tag,
        "summary": row.summary,
        "cold_start_maturity_pct": baseline_res["cold_start_maturity_pct"],
    }
    adapter.index_event(db, event_dict)

    incident_record: Optional[Incident] = None
    chain_eval: Optional[ChainEvaluation] = None
    if evaluate_chain and norm.plane != "ticket":
        window_events = fetch_window_events(db, norm.device_id, norm.timestamp, scenario_tag=norm.scenario_tag)
        chain_eval = evaluate_event_chain(window_events)
        if chain_eval.is_incident:
            incident_record = _upsert_incident(db, chain_eval, scenario_id=norm.scenario_tag, event_rows=window_events)

    db.commit()
    return {
        "event": event_dict,
        "baseline": baseline_res,
        "ticket": ticket_res,
        "incident": incident_to_dict(incident_record) if incident_record else None,
    }


def ingest_scenario_batch(
    db: Session,
    envelopes: List[RawEnvelope],
    *,
    scenario_id: str,
    scenario_title: str,
    run_tag: Optional[str] = None,
) -> Dict[str, Any]:
    """Ingest a complete multi-plane scenario batch and produce at most one correlated incident."""
    tag = run_tag or f"{scenario_id}-{uuid.uuid4().hex[:6]}"
    results: List[Dict[str, Any]] = []
    suppressed = 0
    scope_violations = 0

    for idx, env in enumerate(envelopes):
        res = ingest_envelope(
            db,
            env,
            scenario_tag=tag,
            evaluate_chain=False,
            update_baseline=False,
            seq_nonce=f"{tag}-{idx}",
        )
        results.append(res)
        if res["ticket"]["ticket_status"] == "suppressed":
            suppressed += 1
        elif res["ticket"]["ticket_status"] == "scope_violation":
            scope_violations += 1

    anchor = datetime.now(timezone.utc)
    window_events = fetch_window_events(db, device_id="", anchor_time=anchor, scenario_tag=tag)
    chain_eval = evaluate_event_chain(window_events)

    incident_record: Optional[Incident] = None
    if chain_eval.is_incident:
        incident_record = _upsert_incident(
            db,
            chain_eval,
            scenario_id=scenario_id,
            title_override=f"{scenario_id}: {scenario_title}",
            event_rows=window_events,
        )
        # Flag device status visually
        dev = db.execute(select(Device).where(Device.device_id == incident_record.device_id)).scalar_one_or_none()
        if dev:
            dev.status = "alert" if incident_record.severity in {"critical", "high"} else "degraded"
        db.commit()

    return {
        "run_tag": tag,
        "events": [r["event"] for r in results],
        "suppressed_count": suppressed,
        "scope_violations": scope_violations,
        "evaluation": {
            "is_incident": chain_eval.is_incident,
            "confidence_score": chain_eval.confidence_score,
            "structural_score": chain_eval.structural_score,
            "neural_score": chain_eval.neural_score,
            "attack_stage": chain_eval.attack_stage,
            "evidence_summary": chain_eval.evidence_summary,
            "ticket_violation": chain_eval.ticket_violation,
            "recommended_action": chain_eval.recommended_action,
            "score_breakdown": chain_eval.score_breakdown,
        },
        "incident": incident_to_dict(incident_record) if incident_record else None,
    }


def _upsert_incident(
    db: Session,
    chain_eval: ChainEvaluation,
    *,
    scenario_id: Optional[str] = None,
    title_override: Optional[str] = None,
    event_rows: List[Dict[str, Any]],
) -> Incident:
    existing = None
    if scenario_id and "-" in scenario_id:
        existing = db.execute(
            select(Incident)
            .where(Incident.scenario_id == scenario_id, Incident.status == "open")
            .order_by(Incident.created_at.desc())
            .limit(1)
        ).scalar_one_or_none()

    first_seen = event_rows[0]["timestamp"] if event_rows else datetime.now(timezone.utc)
    last_seen = event_rows[-1]["timestamp"] if event_rows else datetime.now(timezone.utc)
    title = title_override or f"{chain_eval.attack_stage} on {chain_eval.primary_device_id}"

    if existing is None:
        inc_id = f"INC-{uuid.uuid4().hex[:8].upper()}"
        existing = Incident(
            incident_id=inc_id,
            title=title[:200],
            device_id=chain_eval.primary_device_id,
            actor_id=chain_eval.primary_actor_id,
            attack_stage=chain_eval.attack_stage,
            severity=chain_eval.severity,
            status="open",
            confidence_score=chain_eval.confidence_score,
            structural_score=chain_eval.structural_score,
            neural_score=chain_eval.neural_score,
            planes_json=json.dumps(chain_eval.planes),
            evidence_chain_json=json.dumps(chain_eval.evidence_chain, default=str),
            graph_json=json.dumps(chain_eval.graph_data, default=str),
            score_breakdown_json=json.dumps(chain_eval.score_breakdown),
            recommended_action=chain_eval.recommended_action,
            recommended_action_params_json=json.dumps(chain_eval.recommended_action_params),
            ticket_violation=chain_eval.ticket_violation,
            ticket_id=chain_eval.ticket_id,
            config_diff=chain_eval.config_diff,
            scenario_id=scenario_id,
            event_count=len(chain_eval.evidence_chain),
            first_seen_at=first_seen,
            last_seen_at=last_seen,
        )
        db.add(existing)
    else:
        existing.attack_stage = chain_eval.attack_stage
        existing.severity = chain_eval.severity
        existing.confidence_score = chain_eval.confidence_score
        existing.structural_score = chain_eval.structural_score
        existing.neural_score = chain_eval.neural_score
        existing.planes_json = json.dumps(chain_eval.planes)
        existing.evidence_chain_json = json.dumps(chain_eval.evidence_chain, default=str)
        existing.graph_json = json.dumps(chain_eval.graph_data, default=str)
        existing.score_breakdown_json = json.dumps(chain_eval.score_breakdown)
        existing.recommended_action = chain_eval.recommended_action
        existing.recommended_action_params_json = json.dumps(chain_eval.recommended_action_params)
        existing.ticket_violation = chain_eval.ticket_violation
        existing.ticket_id = chain_eval.ticket_id
        existing.config_diff = chain_eval.config_diff
        existing.event_count = len(chain_eval.evidence_chain)
        existing.last_seen_at = last_seen

    db.flush()

    ev_ids = [e["event_id"] for e in event_rows]
    if ev_ids:
        db_evs = db.execute(select(TelemetryEvent).where(TelemetryEvent.event_id.in_(ev_ids))).scalars().all()
        for r in db_evs:
            r.incident_id = existing.incident_id
    db.flush()
    return existing


def incident_to_dict(row: Incident) -> Dict[str, Any]:
    return {
        "incident_id": row.incident_id,
        "title": row.title,
        "device_id": row.device_id,
        "actor_id": row.actor_id,
        "attack_stage": row.attack_stage,
        "severity": row.severity,
        "status": row.status,
        "confidence_score": row.confidence_score,
        "structural_score": row.structural_score,
        "neural_score": row.neural_score,
        "planes": json.loads(row.planes_json or "[]"),
        "evidence_chain": json.loads(row.evidence_chain_json or "[]"),
        "graph": json.loads(row.graph_json or '{"nodes":[],"edges":[]}'),
        "score_breakdown": json.loads(row.score_breakdown_json or "{}"),
        "recommended_action": row.recommended_action,
        "recommended_action_params": json.loads(row.recommended_action_params_json or "{}"),
        "ticket_violation": row.ticket_violation,
        "ticket_id": row.ticket_id,
        "config_diff": row.config_diff,
        "scenario_id": row.scenario_id,
        "event_count": row.event_count,
        "first_seen_at": row.first_seen_at.isoformat() if row.first_seen_at else None,
        "last_seen_at": row.last_seen_at.isoformat() if row.last_seen_at else None,
        "created_at": row.created_at.isoformat() if row.created_at else None,
    }
