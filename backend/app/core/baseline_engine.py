"""Behavioural baseline engine with per-device, per-role, time-window cold-start blending.

Formula:
    alpha = n / (n + k), with k = 50
    B_eff = alpha * B_device + (1 - alpha) * B_role
"""

from __future__ import annotations

import json
import math
from dataclasses import dataclass, field
from typing import Any, Dict, List

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.collector.normalizer import NormalizedEvent
from app.db.models import BaselineState, Device

COLD_START_K = 50.0


@dataclass
class ProfileStats:
    count: int = 0
    window_counts: Dict[str, int] = field(default_factory=dict)
    event_type_counts: Dict[str, int] = field(default_factory=dict)
    actor_counts: Dict[str, int] = field(default_factory=dict)
    src_ip_counts: Dict[str, int] = field(default_factory=dict)
    tunnel_names: List[str] = field(default_factory=list)
    peer_asns: List[str] = field(default_factory=list)
    egress_n: int = 0
    egress_mean: float = 0.0
    egress_m2: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "count": self.count,
            "window_counts": self.window_counts,
            "event_type_counts": self.event_type_counts,
            "actor_counts": self.actor_counts,
            "src_ip_counts": self.src_ip_counts,
            "tunnel_names": self.tunnel_names[-50:],
            "peer_asns": self.peer_asns[-50:],
            "egress_n": self.egress_n,
            "egress_mean": self.egress_mean,
            "egress_m2": self.egress_m2,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ProfileStats":
        return cls(
            count=int(data.get("count", 0)),
            window_counts=dict(data.get("window_counts", {})),
            event_type_counts=dict(data.get("event_type_counts", {})),
            actor_counts=dict(data.get("actor_counts", {})),
            src_ip_counts=dict(data.get("src_ip_counts", {})),
            tunnel_names=list(data.get("tunnel_names", [])),
            peer_asns=list(data.get("peer_asns", [])),
            egress_n=int(data.get("egress_n", 0)),
            egress_mean=float(data.get("egress_mean", 0.0)),
            egress_m2=float(data.get("egress_m2", 0.0)),
        )

    @property
    def egress_std(self) -> float:
        if self.egress_n < 2:
            return 5_000_000.0
        var = self.egress_m2 / (self.egress_n - 1)
        return max(1_000_000.0, math.sqrt(max(0.0, var)))

    def observe(self, event: NormalizedEvent) -> None:
        self.count += 1
        bucket = event.time_window_bucket()
        self.window_counts[bucket] = self.window_counts.get(bucket, 0) + 1
        self.event_type_counts[event.event_type] = self.event_type_counts.get(event.event_type, 0) + 1
        self.actor_counts[event.actor_id] = self.actor_counts.get(event.actor_id, 0) + 1

        src_ip = str(event.attributes.get("src_ip") or "")
        if src_ip:
            self.src_ip_counts[src_ip] = self.src_ip_counts.get(src_ip, 0) + 1
        tunnel = str(event.attributes.get("tunnel_name") or "")
        if tunnel and tunnel not in self.tunnel_names:
            self.tunnel_names.append(tunnel)
        peer_asn = str(event.attributes.get("peer_asn") or "")
        if peer_asn and peer_asn not in self.peer_asns:
            self.peer_asns.append(peer_asn)
        if event.plane == "flow":
            val = float(event.attributes.get("bytes_out") or 0.0)
            if val > 0:
                self.egress_n += 1
                delta = val - self.egress_mean
                self.egress_mean += delta / self.egress_n
                delta2 = val - self.egress_mean
                self.egress_m2 += delta * delta2


def compute_cold_start_alpha(observation_count: int, k: float = COLD_START_K) -> float:
    """Compute alpha = n / (n + k) blending weight."""
    n = max(0, int(observation_count))
    return round(n / (n + k), 4)


def compute_cold_start_maturity_pct(observation_count: int, k: float = COLD_START_K) -> float:
    return round(compute_cold_start_alpha(observation_count, k) * 100.0, 1)


def _get_or_init_profile(db: Session, scope_key: str, scope_type: str) -> tuple[BaselineState, ProfileStats]:
    row = db.execute(select(BaselineState).where(BaselineState.scope_key == scope_key)).scalar_one_or_none()
    if row is None:
        stats = ProfileStats()
        row = BaselineState(
            scope_key=scope_key,
            scope_type=scope_type,
            observation_count=0,
            profile_json=json.dumps(stats.to_dict()),
        )
        db.add(row)
        db.flush()
        return row, stats
    return row, ProfileStats.from_dict(json.loads(row.profile_json))


def score_against_profile(event: NormalizedEvent, profile: ProfileStats) -> float:
    """Compute deviation score [0.0, 1.0] against a single baseline profile."""
    if profile.count == 0:
        return min(1.0, 0.25 + event.severity_hint * 0.55)

    dev = 0.0
    total = float(profile.count)
    bucket = event.time_window_bucket()
    window_freq = profile.window_counts.get(bucket, 0) / total
    if window_freq < 0.05:
        dev += 0.16

    evt_freq = profile.event_type_counts.get(event.event_type, 0) / total
    if evt_freq == 0.0:
        dev += 0.24
    elif evt_freq < 0.04:
        dev += 0.10

    actor_freq = profile.actor_counts.get(event.actor_id, 0) / total
    if actor_freq == 0.0 and event.plane in {"auth", "config"}:
        dev += 0.18

    src_ip = str(event.attributes.get("src_ip") or "")
    if src_ip and src_ip not in profile.src_ip_counts and event.plane == "auth":
        dev += 0.18

    if event.attributes.get("unusual_path"):
        dev += 0.16
    if event.attributes.get("reused_credential"):
        dev += 0.20

    tunnel = str(event.attributes.get("tunnel_name") or "")
    if tunnel and (tunnel not in profile.tunnel_names or event.attributes.get("novel_tunnel")):
        dev += 0.34

    peer_asn = str(event.attributes.get("peer_asn") or "")
    if peer_asn and (peer_asn not in profile.peer_asns or event.attributes.get("novel_peer")):
        dev += 0.28
    if event.attributes.get("origin_changed"):
        dev += 0.32
    if abs(float(event.attributes.get("metric_delta") or 0.0)) >= 500:
        dev += 0.26

    if event.plane == "flow":
        bytes_out = float(event.attributes.get("bytes_out") or 0.0)
        if bytes_out > 0 and profile.egress_n >= 2:
            z = max(0.0, (bytes_out - profile.egress_mean) / profile.egress_std)
            dev += min(0.45, z / 10.0)
        elif bytes_out >= 80_000_000:
            dev += 0.38
        if event.attributes.get("beacon_regularity", 0.0) >= 0.75:
            dev += 0.28
        if event.attributes.get("dns_entropy", 0.0) >= 3.8:
            dev += 0.28

    if event.plane == "config" and event.attributes.get("is_sensitive"):
        dev += 0.24

    # Blend structural deviation with parser severity hint
    blended = min(1.0, dev * 0.72 + event.severity_hint * 0.38)
    return round(blended, 4)


def evaluate_and_update_baseline(
    db: Session,
    event: NormalizedEvent,
    *,
    update_on_benign: bool = True,
) -> Dict[str, Any]:
    """Score event using B_eff = alpha * B_device + (1 - alpha) * B_role."""
    device_row = db.execute(select(Device).where(Device.device_id == event.device_id)).scalar_one_or_none()
    role = device_row.role if device_row else "border-router"

    dev_state, dev_profile = _get_or_init_profile(db, f"device:{event.device_id}", "device")
    role_state, role_profile = _get_or_init_profile(db, f"role:{role}", "role")

    n = dev_profile.count
    alpha = compute_cold_start_alpha(n, COLD_START_K)
    b_device = score_against_profile(event, dev_profile)
    b_role = score_against_profile(event, role_profile)
    b_eff = round(alpha * b_device + (1.0 - alpha) * b_role, 4)

    maturity_pct = round(alpha * 100.0, 1)

    # Avoid poisoning baselines with high-severity anomalous events
    if update_on_benign and event.plane != "ticket" and b_eff < 0.45:
        dev_profile.observe(event)
        role_profile.observe(event)
        dev_state.observation_count = dev_profile.count
        dev_state.profile_json = json.dumps(dev_profile.to_dict())
        role_state.observation_count = role_profile.count
        role_state.profile_json = json.dumps(role_profile.to_dict())
        if device_row:
            device_row.observation_count = dev_profile.count
            device_row.maturity_pct = compute_cold_start_maturity_pct(dev_profile.count, COLD_START_K)
            device_row.is_cold_start = dev_profile.count < int(COLD_START_K)
        db.flush()

    return {
        "role": role,
        "observation_count": n,
        "alpha": alpha,
        "cold_start_maturity_pct": maturity_pct,
        "b_device": b_device,
        "b_role": b_role,
        "b_eff": b_eff,
    }


def seed_baseline_profile(db: Session, scope_key: str, scope_type: str, profile: ProfileStats) -> None:
    row = db.execute(select(BaselineState).where(BaselineState.scope_key == scope_key)).scalar_one_or_none()
    if row is None:
        row = BaselineState(
            scope_key=scope_key,
            scope_type=scope_type,
            observation_count=profile.count,
            profile_json=json.dumps(profile.to_dict()),
        )
        db.add(row)
    else:
        row.observation_count = profile.count
        row.profile_json = json.dumps(profile.to_dict())
    db.flush()
