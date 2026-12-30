"""Change ticket & maintenance window telemetry feed parser."""

from __future__ import annotations

from app.collector.base import BaseParser, ParsedSignal, RawEnvelope


class TicketFeedParser(BaseParser):
    parser_name = "ticket_feed"
    vendor = "ITSM / Change Management"
    supported_source_types = ("ticket_feed", "change_ticket", "maintenance_window")
    plane = "ticket"
    description = "Parses approved change tickets and maintenance windows for ticket-aware suppression and scope anti-abuse."
    version = "1.0.0"

    def can_parse(self, envelope: RawEnvelope) -> bool:
        return envelope.source_type.lower() in self.supported_source_types

    def parse(self, envelope: RawEnvelope) -> ParsedSignal:
        p = envelope.payload
        ticket_id = str(p.get("ticket_id") or "CHG-0000")
        allowed_scopes = p.get("allowed_scopes") or ["general"]
        device = str(p.get("device_id") or envelope.device_hint or "edge-rtr-01")
        actor = str(p.get("actor") or p.get("actor_id") or "netops-admin")
        status_val = str(p.get("status") or "approved").lower()
        title = str(p.get("title") or f"Maintenance ticket {ticket_id}")

        return ParsedSignal(
            parser_name=self.parser_name,
            vendor=self.vendor,
            plane=self.plane,
            event_type="change_ticket_window",
            raw_timestamp=str(p.get("timestamp") or p.get("window_start") or ""),
            device_ref=device,
            actor_ref=actor,
            severity_hint=0.0,
            scope_tag=",".join(allowed_scopes) if isinstance(allowed_scopes, list) else str(allowed_scopes),
            summary=f"Ticket {ticket_id} [{status_val}]: {title}",
            raw_excerpt=envelope.raw_line or title,
            attributes={
                "ticket_id": ticket_id,
                "title": title,
                "team": str(p.get("team") or "netops"),
                "allowed_scopes": allowed_scopes if isinstance(allowed_scopes, list) else [str(allowed_scopes)],
                "status": status_val,
                "window_start": str(p.get("window_start") or ""),
                "window_end": str(p.get("window_end") or ""),
                "description": str(p.get("description") or ""),
            },
            ticket_id=ticket_id,
            scenario_tag=p.get("scenario_tag"),
        )
