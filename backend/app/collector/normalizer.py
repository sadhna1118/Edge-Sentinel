"""One Clock, One Identity normalizer for heterogeneous edge telemetry."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from app.collector.base import ParsedSignal

# Canonical fleet device alias registry (hostnames, FQDNs, mgmt IPs, short labels)
DEVICE_ALIASES: Dict[str, str] = {
    "edge-rtr-01": "edge-rtr-01",
    "edge-rtr-01.edgesentinel.lab": "edge-rtr-01",
    "rtr-01": "edge-rtr-01",
    "vyos-border-1": "edge-rtr-01",
    "10.200.1.1": "edge-rtr-01",
    "edge-rtr-02": "edge-rtr-02",
    "edge-rtr-02.edgesentinel.lab": "edge-rtr-02",
    "rtr-02": "edge-rtr-02",
    "vyos-border-2": "edge-rtr-02",
    "10.200.1.2": "edge-rtr-02",
    "fw-perim-01": "fw-perim-01",
    "fw-perim-01.edgesentinel.lab": "fw-perim-01",
    "fw-01": "fw-perim-01",
    "openwrt-fw-1": "fw-perim-01",
    "10.200.2.1": "fw-perim-01",
    "fw-perim-02": "fw-perim-02",
    "fw-perim-02.edgesentinel.lab": "fw-perim-02",
    "fw-02": "fw-perim-02",
    "openwrt-fw-2": "fw-perim-02",
    "10.200.2.2": "fw-perim-02",
    "vpn-gw-01": "vpn-gw-01",
    "vpn-gw-01.edgesentinel.lab": "vpn-gw-01",
    "vpn-01": "vpn-gw-01",
    "wg-gw-1": "vpn-gw-01",
    "10.200.3.1": "vpn-gw-01",
    "vpn-gw-02": "vpn-gw-02",
    "vpn-gw-02.edgesentinel.lab": "vpn-gw-02",
    "vpn-02": "vpn-gw-02",
    "wg-gw-2": "vpn-gw-02",
    "10.200.3.2": "vpn-gw-02",
}

ACTOR_ALIASES: Dict[str, str] = {
    "sadhna": "sadhna.netops",
    "sadhna.lead": "sadhna.netops",
    "sadhna.netops": "sadhna.netops",
    "responder": "responder.secops",
    "secops": "responder.secops",
    "responder.secops": "responder.secops",
    "admin": "netops-admin",
    "netops": "netops-admin",
    "netops-admin": "netops-admin",
    "oxidized": "svc-oxidized",
    "svc-oxidized": "svc-oxidized",
    "ansible-bot": "svc-automation",
    "svc-automation": "svc-automation",
    "root": "root-local",
    "root@jump-01": "root-local",
    "root-local": "root-local",
    "contractor": "ext-contractor",
    "ext-contractor": "ext-contractor",
    "oncall": "oncall-sre",
    "oncall-sre": "oncall-sre",
}

_SYSLOG_MONTH_RE = re.compile(
    r"^(?P<mon>Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})$"
)


@dataclass
class NormalizedEvent:
    event_id: str
    timestamp: datetime
    original_timestamp: str
    clock_skew_seconds: float
    parser_name: str
    vendor: str
    plane: str
    device_id: str
    actor_id: str
    event_type: str
    severity_hint: float
    scope_tag: str
    summary: str
    raw_excerpt: str
    attributes: Dict[str, Any] = field(default_factory=dict)
    ticket_id: Optional[str] = None
    scenario_tag: Optional[str] = None

    def time_window_bucket(self) -> str:
        weekday = self.timestamp.weekday() < 5
        hour = self.timestamp.hour
        if not weekday:
            return "weekend"
        if 8 <= hour < 19:
            return "weekday_business"
        return "weekday_offhours"


def parse_to_utc(raw_ts: str, reference_time: Optional[datetime] = None) -> tuple[datetime, float]:
    """Convert any timestamp string into strict timezone-aware UTC and compute clock skew."""
    ref = reference_time or datetime.now(timezone.utc)
    if ref.tzinfo is None:
        ref = ref.replace(tzinfo=timezone.utc)

    cleaned = (raw_ts or "").strip()
    if not cleaned:
        return ref.astimezone(timezone.utc), 0.0

    # Numeric epoch seconds or milliseconds
    if re.fullmatch(r"\d{10}(\.\d+)?", cleaned):
        dt = datetime.fromtimestamp(float(cleaned), tz=timezone.utc)
        return dt, round((dt - ref).total_seconds(), 3)
    if re.fullmatch(r"\d{13}", cleaned):
        dt = datetime.fromtimestamp(int(cleaned) / 1000.0, tz=timezone.utc)
        return dt, round((dt - ref).total_seconds(), 3)

    # ISO-8601 (with Z or offset or naive)
    try:
        iso_str = cleaned[:-1] + "+00:00" if cleaned.endswith("Z") else cleaned
        dt = datetime.fromisoformat(iso_str)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        dt_utc = dt.astimezone(timezone.utc)
        return dt_utc, round((dt_utc - ref).total_seconds(), 3)
    except ValueError:
        pass

    # RFC 3164 syslog timestamp (e.g. "Dec 30 12:15:02")
    match = _SYSLOG_MONTH_RE.match(cleaned)
    if match:
        parsed_str = f"{ref.year} {match.group('mon')} {match.group('day')} {match.group('time')}"
        dt = datetime.strptime(parsed_str, "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
        return dt, round((dt - ref).total_seconds(), 3)

    return ref.astimezone(timezone.utc), 0.0


def resolve_device_id(raw_ref: str) -> str:
    cleaned = (raw_ref or "unknown-device").strip().lower()
    if cleaned in DEVICE_ALIASES:
        return DEVICE_ALIASES[cleaned]
    if "@" in cleaned:
        cleaned = cleaned.split("@", 1)[-1]
    if cleaned in DEVICE_ALIASES:
        return DEVICE_ALIASES[cleaned]
    sanitized = re.sub(r"[^a-z0-9._-]", "-", cleaned)[:64]
    return sanitized or "unknown-device"


def resolve_actor_id(raw_ref: str) -> str:
    cleaned = (raw_ref or "unknown-actor").strip().lower()
    if cleaned in ACTOR_ALIASES:
        return ACTOR_ALIASES[cleaned]
    if "@" in cleaned:
        user_part = cleaned.split("@", 1)[0]
        if user_part in ACTOR_ALIASES:
            return ACTOR_ALIASES[user_part]
    if cleaned.startswith("domain\\") or "/" in cleaned:
        cleaned = cleaned.replace("\\", "/").split("/")[-1]
        if cleaned in ACTOR_ALIASES:
            return ACTOR_ALIASES[cleaned]
    sanitized = re.sub(r"[^a-z0-9._-]", "-", cleaned)[:64]
    return sanitized or "unknown-actor"


def register_device_alias(alias: str, canonical_device_id: str) -> None:
    DEVICE_ALIASES[alias.strip().lower()] = canonical_device_id.strip().lower()


def normalize_signal(
    signal: ParsedSignal,
    received_at: Optional[str] = None,
    event_seq_nonce: str = "",
) -> NormalizedEvent:
    ref_dt = datetime.now(timezone.utc)
    if received_at:
        ref_dt, _ = parse_to_utc(received_at, ref_dt)

    ts_utc, skew = parse_to_utc(signal.raw_timestamp, ref_dt)
    device_id = resolve_device_id(signal.device_ref)
    actor_id = resolve_actor_id(signal.actor_ref)

    fingerprint_src = (
        f"{ts_utc.isoformat()}|{signal.parser_name}|{device_id}|{actor_id}|"
        f"{signal.event_type}|{signal.summary}|{event_seq_nonce}"
    )
    digest = hashlib.sha256(fingerprint_src.encode("utf-8")).hexdigest()[:16]
    event_id = f"evt-{digest}"

    return NormalizedEvent(
        event_id=event_id,
        timestamp=ts_utc,
        original_timestamp=signal.raw_timestamp or ts_utc.isoformat(),
        clock_skew_seconds=skew,
        parser_name=signal.parser_name,
        vendor=signal.vendor,
        plane=signal.plane,
        device_id=device_id,
        actor_id=actor_id,
        event_type=signal.event_type,
        severity_hint=max(0.0, min(1.0, float(signal.severity_hint))),
        scope_tag=signal.scope_tag or "general",
        summary=signal.summary[:300],
        raw_excerpt=signal.raw_excerpt[:2000],
        attributes=dict(signal.attributes),
        ticket_id=signal.ticket_id,
        scenario_tag=signal.scenario_tag,
    )
