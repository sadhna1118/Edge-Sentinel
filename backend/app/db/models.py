"""SQLAlchemy 2.0 ORM models for EdgeSentinel."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    email: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    full_name: Mapped[str] = mapped_column(String(128), nullable=False)
    role: Mapped[str] = mapped_column(String(24), nullable=False, index=True)  # ADMIN, RESPONDER, ANALYST, AUDITOR
    password_hash: Mapped[str] = mapped_column(String(256), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    last_login_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class Device(Base):
    __tablename__ = "devices"

    device_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    hostname: Mapped[str] = mapped_column(String(128), nullable=False)
    role: Mapped[str] = mapped_column(String(32), nullable=False, index=True)  # border-router, perimeter-firewall, vpn-gateway
    vendor: Mapped[str] = mapped_column(String(64), nullable=False)
    os_version: Mapped[str] = mapped_column(String(64), nullable=False)
    mgmt_ip: Mapped[str] = mapped_column(String(64), nullable=False)
    site: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="healthy", nullable=False)
    is_cold_start: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    observation_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    maturity_pct: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    state_json: Mapped[str] = mapped_column(Text, nullable=False)
    baseline_config: Mapped[str] = mapped_column(Text, nullable=False)
    state_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)


class ChangeTicket(Base):
    __tablename__ = "change_tickets"

    ticket_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    device_id: Mapped[str] = mapped_column(String(64), ForeignKey("devices.device_id"), nullable=False, index=True)
    actor_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    team: Mapped[str] = mapped_column(String(64), nullable=False, default="netops")
    allowed_scopes_json: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="approved", nullable=False)
    window_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    window_end: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class TelemetryEvent(Base):
    __tablename__ = "telemetry_events"
    __table_args__ = (
        Index("ix_tel_device_ts", "device_id", "timestamp"),
        Index("ix_tel_plane_ts", "plane", "timestamp"),
    )

    event_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    ingested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    original_timestamp: Mapped[str] = mapped_column(String(64), nullable=False)
    clock_skew_seconds: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    parser_name: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    vendor: Mapped[str] = mapped_column(String(64), nullable=False)
    plane: Mapped[str] = mapped_column(String(32), nullable=False, index=True)  # auth, config, tunnel, routing, flow, ticket
    device_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    actor_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    severity_hint: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    baseline_deviation: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    anomaly_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    ticket_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    ticket_status: Mapped[str] = mapped_column(String(32), default="none", nullable=False)  # none, suppressed, scope_violation
    scope_tag: Mapped[str] = mapped_column(String(64), default="general", nullable=False)
    summary: Mapped[str] = mapped_column(String(300), nullable=False)
    scenario_tag: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    raw_excerpt: Mapped[str] = mapped_column(Text, default="", nullable=False)
    attributes_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    incident_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)


class Incident(Base):
    __tablename__ = "incidents"

    incident_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    device_id: Mapped[str] = mapped_column(String(64), ForeignKey("devices.device_id"), nullable=False, index=True)
    actor_id: Mapped[str] = mapped_column(String(64), nullable=False)
    attack_stage: Mapped[str] = mapped_column(String(64), nullable=False)
    severity: Mapped[str] = mapped_column(String(24), nullable=False, index=True)  # low, medium, high, critical
    status: Mapped[str] = mapped_column(String(32), default="open", nullable=False, index=True)  # open, contained, restored, dismissed
    confidence_score: Mapped[float] = mapped_column(Float, nullable=False)
    structural_score: Mapped[float] = mapped_column(Float, nullable=False)
    neural_score: Mapped[float] = mapped_column(Float, nullable=False)
    planes_json: Mapped[str] = mapped_column(Text, nullable=False)
    evidence_chain_json: Mapped[str] = mapped_column(Text, nullable=False)
    graph_json: Mapped[str] = mapped_column(Text, nullable=False)
    score_breakdown_json: Mapped[str] = mapped_column(Text, nullable=False)
    recommended_action: Mapped[str] = mapped_column(String(64), nullable=False)
    recommended_action_params_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    ticket_violation: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    ticket_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    config_diff: Mapped[str] = mapped_column(Text, default="", nullable=False)
    scenario_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    event_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class DeviceSnapshot(Base):
    __tablename__ = "device_snapshots"

    snapshot_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    device_id: Mapped[str] = mapped_column(String(64), ForeignKey("devices.device_id"), nullable=False, index=True)
    incident_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    label: Mapped[str] = mapped_column(String(128), nullable=False)
    state_json: Mapped[str] = mapped_column(Text, nullable=False)
    running_config: Mapped[str] = mapped_column(Text, nullable=False)
    sha256_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    created_by: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class ContainmentAction(Base):
    __tablename__ = "containment_actions"

    action_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    incident_id: Mapped[str] = mapped_column(String(64), ForeignKey("incidents.incident_id"), nullable=False, index=True)
    device_id: Mapped[str] = mapped_column(String(64), ForeignKey("devices.device_id"), nullable=False, index=True)
    action_type: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="executed", nullable=False)  # executed, undone
    executed_by: Mapped[str] = mapped_column(String(64), nullable=False)
    undone_by: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    pre_snapshot_id: Mapped[str] = mapped_column(String(64), ForeignKey("device_snapshots.snapshot_id"), nullable=False)
    pre_action_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    post_action_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    restored_sha256: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    sha256_verified: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    action_diff: Mapped[str] = mapped_column(Text, default="", nullable=False)
    restore_diff: Mapped[str] = mapped_column(Text, default="", nullable=False)
    params_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    summary: Mapped[str] = mapped_column(String(300), nullable=False)
    executed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    undone_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    timestamp: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    actor: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    role: Mapped[str] = mapped_column(String(32), nullable=False)
    action: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    target: Mapped[str] = mapped_column(String(128), nullable=False)
    outcome: Mapped[str] = mapped_column(String(32), nullable=False)
    details_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    entry_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)


class LofoRun(Base):
    __tablename__ = "lofo_runs"

    run_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    triggered_by: Mapped[str] = mapped_column(String(64), nullable=False)
    trials_per_scenario: Mapped[int] = mapped_column(Integer, nullable=False)
    duration_ms: Mapped[float] = mapped_column(Float, nullable=False)
    results_json: Mapped[str] = mapped_column(Text, nullable=False)


class BaselineState(Base):
    __tablename__ = "baseline_states"

    scope_key: Mapped[str] = mapped_column(String(128), primary_key=True)  # device:<id> or role:<role>
    scope_type: Mapped[str] = mapped_column(String(16), nullable=False, index=True)  # device, role
    observation_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    profile_json: Mapped[str] = mapped_column(Text, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)


class ScenarioRun(Base):
    __tablename__ = "scenario_runs"

    run_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    scenario_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    category: Mapped[str] = mapped_column(String(32), nullable=False)  # attack, legitimate, dataset
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    verdict: Mapped[str] = mapped_column(String(48), nullable=False)
    events_ingested: Mapped[int] = mapped_column(Integer, nullable=False)
    suppressed_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    scope_violations: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    incidents_created: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    incident_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    confidence_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    details_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    executed_by: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
