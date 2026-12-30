"""VyOS Syslog, SSH, and AAA admin authentication parser."""

from __future__ import annotations

import re

from app.collector.base import BaseParser, ParsedSignal, RawEnvelope

_SSH_LINE_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T[\d:.+-Z]+)\s+"
    r"(?P<host>[\w.-]+)\s+(?:sshd|vyos-aaa|pam_unix)(?:\[\d+\])?:\s+(?P<msg>.+)$"
)
_USER_RE = re.compile(r"(?:user|for)\s+(?P<user>[\w.@\\-]+)", re.IGNORECASE)
_IP_RE = re.compile(r"from\s+(?P<ip>(?:\d{1,3}\.){3}\d{1,3})")


class VyOSSyslogParser(BaseParser):
    parser_name = "vyos_syslog"
    vendor = "VyOS / Linux Edge"
    supported_source_types = ("vyos_syslog", "syslog", "ssh_aaa")
    plane = "auth"
    description = "Parses RFC 3164/5424 syslog, SSH logins, sudo escalation, and AAA events from VyOS/edge routers."
    version = "1.1.0"

    def can_parse(self, envelope: RawEnvelope) -> bool:
        return envelope.source_type.lower() in self.supported_source_types

    def parse(self, envelope: RawEnvelope) -> ParsedSignal:
        p = envelope.payload
        raw = envelope.raw_line.strip()
        ts = str(p.get("timestamp") or "")
        host = str(p.get("device_id") or envelope.device_hint or "")
        actor = str(p.get("actor") or p.get("user") or "")
        src_ip = str(p.get("src_ip") or "")
        event_type = str(p.get("event_type") or "")
        msg = str(p.get("message") or raw)

        if raw and (not host or not ts or not actor):
            match = _SSH_LINE_RE.match(raw)
            if match:
                ts = ts or match.group("ts")
                host = host or match.group("host")
                msg = match.group("msg")
            if not actor:
                u_match = _USER_RE.search(msg)
                if u_match:
                    actor = u_match.group("user")
            if not src_ip:
                ip_match = _IP_RE.search(msg)
                if ip_match:
                    src_ip = ip_match.group("ip")

        lower_msg = msg.lower()
        if not event_type:
            if "accepted" in lower_msg or "login success" in lower_msg:
                event_type = "admin_login_success"
            elif "failed" in lower_msg or "invalid user" in lower_msg:
                event_type = "admin_login_failed"
            elif "sudo" in lower_msg or "privilege" in lower_msg:
                event_type = "privilege_escalation"
            elif "lateral" in lower_msg or "pivot" in lower_msg:
                event_type = "lateral_admin_hop"
            else:
                event_type = "syslog_auth_event"

        severity = float(p.get("severity_hint", 0.0))
        if severity == 0.0:
            if event_type in {"privilege_escalation", "lateral_admin_hop"}:
                severity = 0.62
            elif event_type == "admin_login_failed":
                severity = 0.45
            elif "offhours" in lower_msg or "external" in lower_msg or "reused" in lower_msg:
                severity = 0.52
            else:
                severity = 0.15

        scope_tag = str(p.get("scope_tag") or ("admin_access" if "login" in event_type else event_type))
        session_id = str(p.get("session_id") or "")
        summary = p.get("summary") or f"{event_type.replace('_', ' ').title()} by {actor or 'unknown'} from {src_ip or 'local'}"

        return ParsedSignal(
            parser_name=self.parser_name,
            vendor=self.vendor,
            plane=self.plane,
            event_type=event_type,
            raw_timestamp=ts,
            device_ref=host or "edge-rtr-01",
            actor_ref=actor or "unknown-actor",
            severity_hint=min(1.0, max(0.0, severity)),
            scope_tag=scope_tag,
            summary=str(summary),
            raw_excerpt=raw or msg,
            attributes={
                "src_ip": src_ip,
                "auth_method": str(p.get("auth_method") or "ssh-key"),
                "session_id": session_id,
                "mfa_verified": bool(p.get("mfa_verified", True)),
                "unusual_path": bool(p.get("unusual_path", False)),
                "reused_credential": bool(p.get("reused_credential", False)),
                "off_hours": bool(p.get("off_hours", False)),
                "message": msg,
            },
            ticket_id=p.get("ticket_id"),
            scenario_tag=p.get("scenario_tag"),
        )
