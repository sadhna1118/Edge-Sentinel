"""Oxidized-style config snapshot & unified diff parser."""

from __future__ import annotations

from typing import List

from app.collector.base import BaseParser, ParsedSignal, RawEnvelope

_RISK_PATTERNS: List[tuple[str, str, float]] = [
    ("wireguard", "wireguard_tunnel", 0.72),
    ("wg-rogue", "wireguard_tunnel", 0.80),
    ("ipsec", "ipsec_tunnel", 0.65),
    ("authorized-keys", "ssh_key", 0.76),
    ("ssh-rsa", "ssh_key", 0.72),
    ("ssh-ed25519", "ssh_key", 0.68),
    ("backdoor", "backdoor_user", 0.88),
    ("system login user", "local_user", 0.66),
    ("bgp", "bgp_prefix", 0.70),
    ("ospf", "ospf_metric", 0.64),
    ("rule 999", "acl_tamper", 0.74),
    ("action accept", "acl_change", 0.56),
    ("firmware", "firmware_tamper", 0.78),
    ("ntp server", "ntp_update", 0.14),
    ("backup", "config_backup", 0.08),
]


class ConfigDiffParser(BaseParser):
    parser_name = "config_diff"
    vendor = "Oxidized / Multi-Vendor Config"
    supported_source_types = ("config_diff", "oxidized_diff", "config_snapshot")
    plane = "config"
    description = "Parses Oxidized-style running configuration snapshots and unified diffs with semantic risk classification."
    version = "1.2.0"

    def can_parse(self, envelope: RawEnvelope) -> bool:
        return envelope.source_type.lower() in self.supported_source_types

    def parse(self, envelope: RawEnvelope) -> ParsedSignal:
        p = envelope.payload
        diff_text = str(p.get("diff") or envelope.raw_line or "")
        added_lines = [line[1:].strip() for line in diff_text.splitlines() if line.startswith("+") and not line.startswith("+++")]
        removed_lines = [line[1:].strip() for line in diff_text.splitlines() if line.startswith("-") and not line.startswith("---")]
        joined_added = "\n".join(added_lines).lower()

        detected_scope = str(p.get("scope_tag") or "")
        inferred_risk = 0.25
        for token, scope, weight in _RISK_PATTERNS:
            if token in joined_added:
                if not detected_scope:
                    detected_scope = scope
                inferred_risk = max(inferred_risk, weight)

        if not detected_scope:
            detected_scope = "config_change"

        severity = float(p.get("severity_hint", 0.0)) or inferred_risk
        event_type = str(p.get("event_type") or "config_diff_detected")
        actor = str(p.get("actor") or p.get("author") or "svc-oxidized")
        device = str(p.get("device_id") or envelope.device_hint or "edge-rtr-01")
        summary = str(
            p.get("summary")
            or f"Config diff ({detected_scope}): +{len(added_lines)} / -{len(removed_lines)} lines on {device}"
        )

        return ParsedSignal(
            parser_name=self.parser_name,
            vendor=self.vendor,
            plane=self.plane,
            event_type=event_type,
            raw_timestamp=str(p.get("timestamp") or ""),
            device_ref=device,
            actor_ref=actor,
            severity_hint=min(1.0, max(0.0, severity)),
            scope_tag=detected_scope,
            summary=summary,
            raw_excerpt=diff_text[:2000],
            attributes={
                "diff": diff_text,
                "added_count": len(added_lines),
                "removed_count": len(removed_lines),
                "added_preview": added_lines[:6],
                "section": str(p.get("section") or detected_scope),
                "commit_id": str(p.get("commit_id") or ""),
                "is_sensitive": inferred_risk >= 0.55 or bool(p.get("is_sensitive", False)),
                "config_drift": bool(p.get("config_drift", False)),
            },
            ticket_id=p.get("ticket_id"),
            scenario_tag=p.get("scenario_tag"),
        )
