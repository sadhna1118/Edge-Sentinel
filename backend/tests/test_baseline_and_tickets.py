"""Tests for cold-start blending math, ticket suppression, and ticket-piggybacking detection."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from app.collector.normalizer import NormalizedEvent
from app.core.baseline_engine import compute_cold_start_alpha, compute_cold_start_maturity_pct
from app.core.ticket_suppressor import evaluate_ticket_context
from app.db.database import SessionLocal
from app.db.models import ChangeTicket


def test_cold_start_blending_formula():
    assert compute_cold_start_alpha(0, k=50) == 0.0
    assert compute_cold_start_alpha(50, k=50) == 0.5
    assert compute_cold_start_alpha(8, k=50) == round(8 / 58, 4)
    assert compute_cold_start_maturity_pct(8, k=50) == 13.8
    assert compute_cold_start_maturity_pct(450, k=50) == 90.0


def test_ticket_suppression_and_piggybacking(client):
    now = datetime.now(timezone.utc)
    with SessionLocal() as db:
        ticket_id = "CHG-UNIT-NTP-99"
        if db.get(ChangeTicket, ticket_id) is None:
            db.add(
                ChangeTicket(
                    ticket_id=ticket_id,
                    title="Unit Test NTP Change",
                    device_id="vpn-gw-02",
                    actor_id="ext-contractor",
                    team="netops",
                    allowed_scopes_json='["ntp_update"]',
                    status="approved",
                    window_start=now - timedelta(minutes=15),
                    window_end=now + timedelta(minutes=30),
                    description="NTP only",
                )
            )
            db.commit()

        benign_ev = NormalizedEvent(
            event_id="evt-u-benign",
            timestamp=now,
            original_timestamp=now.isoformat(),
            clock_skew_seconds=0.0,
            parser_name="config_diff",
            vendor="Oxidized",
            plane="config",
            device_id="vpn-gw-02",
            actor_id="ext-contractor",
            event_type="config_diff_detected",
            severity_hint=0.2,
            scope_tag="ntp_update",
            summary="NTP server pool updated",
            raw_excerpt="+ntp server 10.200.0.10",
            ticket_id=ticket_id,
        )
        res_ok = evaluate_ticket_context(db, benign_ev, base_score=0.50)
        assert res_ok["ticket_status"] == "suppressed"
        assert res_ok["adjusted_score"] < 0.15

        piggy_ev = NormalizedEvent(
            event_id="evt-u-piggy",
            timestamp=now,
            original_timestamp=now.isoformat(),
            clock_skew_seconds=0.0,
            parser_name="config_diff",
            vendor="Oxidized",
            plane="config",
            device_id="vpn-gw-02",
            actor_id="ext-contractor",
            event_type="config_diff_detected",
            severity_hint=0.8,
            scope_tag="wireguard_tunnel",
            summary="Out-of-scope rogue tunnel under NTP ticket",
            raw_excerpt="+[Interface wg-stealth]",
            attributes={"is_sensitive": True},
            ticket_id=ticket_id,
        )
        res_viol = evaluate_ticket_context(db, piggy_ev, base_score=0.60)
        assert res_viol["ticket_status"] == "scope_violation"
        assert res_viol["flag"] == "TICKET_SCOPE_VIOLATION"
        assert res_viol["adjusted_score"] > 0.90
