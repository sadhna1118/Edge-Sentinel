"""OpenWrt firewall ACL & admin LuCI/ubus log parser."""

from __future__ import annotations

from app.collector.base import BaseParser, ParsedSignal, RawEnvelope


class OpenWrtFWParser(BaseParser):
    parser_name = "openwrt_fw"
    vendor = "OpenWrt / nftables Edge FW"
    supported_source_types = ("openwrt_fw", "firewall_log", "openwrt_acl")
    plane = "config"
    description = "Parses OpenWrt firewall rule edits, LuCI/ubus admin actions, and nftables ACL permit/deny logs."
    version = "1.0.0"

    def can_parse(self, envelope: RawEnvelope) -> bool:
        return envelope.source_type.lower() in self.supported_source_types

    def parse(self, envelope: RawEnvelope) -> ParsedSignal:
        p = envelope.payload
        action = str(p.get("action") or "rule_modified").lower()
        rule_name = str(p.get("rule_name") or "acl-default")
        device = str(p.get("device_id") or envelope.device_hint or "fw-perim-01")
        actor = str(p.get("actor") or "netops-admin")
        plane = str(p.get("plane") or ("auth" if "login" in action else "config"))

        event_type = str(p.get("event_type") or f"fw_{action}")
        severity = float(p.get("severity_hint", 0.0))
        if severity == 0.0:
            if any(tok in action for tok in ("allow_any", "tamper", "bypass", "disable")):
                severity = 0.74
            elif "firmware" in action:
                severity = 0.76
            elif "bulk" in action or "rule_modified" in action:
                severity = 0.42
            else:
                severity = 0.16

        scope_tag = str(p.get("scope_tag") or ("acl_tamper" if severity >= 0.65 else "acl_change"))
        summary = str(p.get("summary") or f"OpenWrt FW {action} on rule '{rule_name}' ({device})")

        return ParsedSignal(
            parser_name=self.parser_name,
            vendor=self.vendor,
            plane=plane,
            event_type=event_type,
            raw_timestamp=str(p.get("timestamp") or ""),
            device_ref=device,
            actor_ref=actor,
            severity_hint=min(1.0, max(0.0, severity)),
            scope_tag=scope_tag,
            summary=summary,
            raw_excerpt=envelope.raw_line or summary,
            attributes={
                "action": action,
                "rule_name": rule_name,
                "zone": str(p.get("zone") or "wan"),
                "proto": str(p.get("proto") or "any"),
                "dst_port": str(p.get("dst_port") or "any"),
                "is_sensitive": severity >= 0.55 or bool(p.get("is_sensitive", False)),
                "diff": str(p.get("diff") or ""),
            },
            ticket_id=p.get("ticket_id"),
            scenario_tag=p.get("scenario_tag"),
        )
