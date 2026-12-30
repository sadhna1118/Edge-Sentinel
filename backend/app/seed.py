"""Idempotent database seeder for demo RBAC users, 6-device fleet, baselines, and initial LOFO run."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.core.baseline_engine import COLD_START_K, ProfileStats, compute_cold_start_maturity_pct, seed_baseline_profile
from app.db.models import ChangeTicket, Device, LofoRun, TelemetryEvent, User
from app.response.emulator import build_initial_fleet
from app.security.auth import hash_password
from app.storage.audit import append_audit_log
from app.validation.lofo_evaluator import run_lofo_evaluation

logger = logging.getLogger("edgesentinel.seed")


def _build_role_baseline(role: str) -> ProfileStats:
    base_egress = {"border-router": 9_500_000.0, "perimeter-firewall": 6_200_000.0, "vpn-gateway": 11_000_000.0}
    tunnels = ["wg-corp0", "ipsec-dr0"] if role == "vpn-gateway" else []
    asns = ["64501", "local"] if role == "border-router" else ["local"]
    return ProfileStats(
        count=320,
        window_counts={"weekday_business": 265, "weekday_offhours": 35, "weekend": 20},
        event_type_counts={"admin_login_success": 90, "egress_flow": 180, "bgp_route_update": 20, "config_backup": 30},
        actor_counts={"sadhna.netops": 140, "responder.secops": 100, "svc-oxidized": 50, "netops-admin": 30},
        src_ip_counts={"10.200.10.5": 200, "10.200.10.9": 120},
        tunnel_names=tunnels,
        peer_asns=asns,
        egress_n=150,
        egress_mean=base_egress.get(role, 8_000_000.0),
        egress_m2=150 * (3_000_000.0 ** 2),
    )


def seed_database(db: Session, *, run_initial_lofo: bool = True) -> None:
    settings = get_settings()

    # 1. Seed RBAC users from environment passwords (zero hardcoded password literals)
    demo_users = [
        ("sadhna", "sadhna@edgesentinel.lab", "Sadhna (Admin)", "ADMIN", settings.demo_admin_password),
        ("responder", "responder@edgesentinel.lab", "SecOps Responder", "RESPONDER", settings.demo_responder_password),
        ("analyst", "analyst@edgesentinel.lab", "SOC Analyst", "ANALYST", settings.demo_analyst_password),
        ("auditor", "auditor@edgesentinel.lab", "Compliance Auditor", "AUDITOR", settings.demo_auditor_password),
    ]
    users_added = 0
    for username, email, full_name, role, pw in demo_users:
        if not pw:
            raise RuntimeError(
                f"Demo password env var missing for role {role}. Run start.ps1/start.sh to populate .env."
            )
        existing = db.execute(select(User).where(User.username == username)).scalar_one_or_none()
        if existing is None:
            db.add(
                User(
                    username=username,
                    email=email,
                    full_name=full_name,
                    role=role,
                    password_hash=hash_password(pw),
                    is_active=True,
                )
            )
            users_added += 1

    # 2. Seed 6 sandboxed emulated edge devices + role/device baselines
    for role in ("border-router", "perimeter-firewall", "vpn-gateway"):
        seed_baseline_profile(db, f"role:{role}", "role", _build_role_baseline(role))

    fleet_added = 0
    for spec in build_initial_fleet():
        dev = db.execute(select(Device).where(Device.device_id == spec["device_id"])).scalar_one_or_none()
        if dev is None:
            maturity = compute_cold_start_maturity_pct(spec["observation_count"], COLD_START_K)
            db.add(
                Device(
                    device_id=spec["device_id"],
                    hostname=spec["hostname"],
                    role=spec["role"],
                    vendor=spec["vendor"],
                    os_version=spec["os_version"],
                    mgmt_ip=spec["mgmt_ip"],
                    site=spec["site"],
                    status="healthy",
                    is_cold_start=spec["is_cold_start"],
                    observation_count=spec["observation_count"],
                    maturity_pct=maturity,
                    state_json=spec["state_json"],
                    baseline_config=spec["baseline_config"],
                    state_sha256=spec["state_sha256"],
                )
            )
            profile = _build_role_baseline(spec["role"])
            profile.count = spec["observation_count"]
            seed_baseline_profile(db, f"device:{spec['device_id']}", "device", profile)
            fleet_added += 1

    db.flush()

    # 3. Seed baseline approved tickets & quiet routine telemetry if empty
    now = datetime.now(timezone.utc)
    if db.execute(select(ChangeTicket).limit(1)).scalar_one_or_none() is None:
        db.add_all(
            [
                ChangeTicket(
                    ticket_id="CHG-BAK-0901",
                    title="Nightly Oxidized Config Backup",
                    device_id="edge-rtr-01",
                    actor_id="svc-oxidized",
                    team="automation",
                    allowed_scopes_json=json.dumps(["config_backup"]),
                    status="approved",
                    window_start=now - timedelta(hours=2),
                    window_end=now + timedelta(hours=22),
                    description="Recurring read-only configuration backup window.",
                ),
                ChangeTicket(
                    ticket_id="CHG-NTP-0902",
                    title="Scheduled NTP Pool Verification",
                    device_id="vpn-gw-01",
                    actor_id="sadhna.netops",
                    team="netops",
                    allowed_scopes_json=json.dumps(["ntp_update"]),
                    status="approved",
                    window_start=now - timedelta(hours=1),
                    window_end=now + timedelta(hours=6),
                    description="Routine NTP synchronization check on HQ VPN gateway.",
                ),
            ]
        )

    if db.execute(select(TelemetryEvent).limit(1)).scalar_one_or_none() is None:
        routine = [
            ("evt-seed-001", "vyos_syslog", "VyOS / Linux Edge", "auth", "edge-rtr-01", "sadhna.netops", "admin_login_success", 0.12, 0.08, "Routine SSH login from NOC bastion 10.200.10.5"),
            ("evt-seed-002", "config_diff", "Oxidized / Multi-Vendor Config", "config", "edge-rtr-01", "svc-oxidized", "config_backup", 0.08, 0.02, "Nightly Oxidized snapshot verified clean (no drift)"),
            ("evt-seed-003", "netflow_ipfix", "NetFlow v9 / IPFIX / WireGuard", "flow", "vpn-gw-01", "data-plane", "egress_flow", 0.10, 0.07, "Steady encrypted corporate mesh traffic on wg-corp0 (9.4 MB)"),
            ("evt-seed-004", "frr_routing", "FRRouting (BGP / OSPF)", "routing", "edge-rtr-02", "frr-bgpd", "ospf_route_update", 0.16, 0.14, "Cold-start router OSPF neighbor hello steady (role baseline weighted 86.2%)"),
            ("evt-seed-005", "openwrt_fw", "OpenWrt / nftables Edge FW", "config", "fw-perim-01", "responder.secops", "fw_health_check", 0.09, 0.05, "Periodic nftables ACL integrity check passed"),
        ]
        for idx, (eid, parser, vendor, plane, dev_id, actor, etype, bdev, anom, summary) in enumerate(routine):
            ts = now - timedelta(minutes=(len(routine) - idx) * 4)
            db.add(
                TelemetryEvent(
                    event_id=eid,
                    timestamp=ts,
                    original_timestamp=ts.isoformat(),
                    clock_skew_seconds=0.0,
                    parser_name=parser,
                    vendor=vendor,
                    plane=plane,
                    device_id=dev_id,
                    actor_id=actor,
                    event_type=etype,
                    severity_hint=bdev,
                    baseline_deviation=bdev,
                    anomaly_score=anom,
                    ticket_id="CHG-BAK-0901" if eid == "evt-seed-002" else None,
                    ticket_status="suppressed" if eid == "evt-seed-002" else "none",
                    scope_tag="general",
                    summary=summary,
                    raw_excerpt=summary,
                    attributes_json="{}",
                )
            )

    if fleet_added > 0 or users_added > 0:
        append_audit_log(
            db,
            actor="system-bootstrap",
            role="SYSTEM",
            action="FLEET_AND_RBAC_SEEDED",
            target="edgesentinel-sandbox",
            outcome="success",
            details={"users_added": users_added, "devices_added": fleet_added},
            commit=False,
        )

    db.commit()

    # 4. Pre-compute one genuine live LOFO benchmark run so the dashboard opens with real metrics
    if run_initial_lofo and db.execute(select(LofoRun).limit(1)).scalar_one_or_none() is None:
        logger.info("Computing initial live LOFO benchmark across 10 attack families...")
        lofo_res = run_lofo_evaluation(trials_per_scenario=4, seed=42)
        db.add(
            LofoRun(
                run_id=lofo_res["run_id"],
                triggered_by="system-bootstrap",
                trials_per_scenario=4,
                duration_ms=lofo_res["duration_ms"],
                results_json=json.dumps(lofo_res),
            )
        )
        append_audit_log(
            db,
            actor="system-bootstrap",
            role="SYSTEM",
            action="INITIAL_LOFO_COMPLETED",
            target=lofo_res["run_id"],
            outcome="success",
            details={"es_f1": lofo_res["summary"]["edgesentinel"]["f1_score"]},
        )
        db.commit()
