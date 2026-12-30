"""FRRouting BGP and OSPF route/peer update parser."""

from __future__ import annotations

from app.collector.base import BaseParser, ParsedSignal, RawEnvelope


class FRRRoutingParser(BaseParser):
    parser_name = "frr_routing"
    vendor = "FRRouting (BGP / OSPF)"
    supported_source_types = ("frr_routing", "bgp_update", "ospf_update", "routing")
    plane = "routing"
    description = "Parses FRRouting BGP prefix announcements, AS-path changes, peer flaps, and OSPF metric updates."
    version = "1.0.0"

    def can_parse(self, envelope: RawEnvelope) -> bool:
        return envelope.source_type.lower() in self.supported_source_types

    def parse(self, envelope: RawEnvelope) -> ParsedSignal:
        p = envelope.payload
        protocol = str(p.get("protocol") or "BGP").upper()
        prefix = str(p.get("prefix") or "0.0.0.0/0")
        peer_asn = str(p.get("peer_asn") or "")
        next_hop = str(p.get("next_hop") or "")
        event_type = str(p.get("event_type") or f"{protocol.lower()}_route_update")

        origin_changed = bool(p.get("origin_changed", False))
        metric_delta = float(p.get("metric_delta", 0.0))

        severity = float(p.get("severity_hint", 0.0))
        if severity == 0.0:
            if "hijack" in event_type or origin_changed:
                severity = 0.80
            elif "poison" in event_type or abs(metric_delta) >= 500:
                severity = 0.72
            elif "flap" in event_type:
                severity = 0.45
            else:
                severity = 0.18

        scope_tag = str(
            p.get("scope_tag")
            or ("bgp_prefix" if protocol == "BGP" else "ospf_metric")
        )
        device = str(p.get("device_id") or envelope.device_hint or "edge-rtr-01")
        actor = str(p.get("actor") or "frr-bgpd")
        summary = str(
            p.get("summary")
            or f"{protocol} {event_type}: prefix {prefix} via AS{peer_asn or 'local'} next-hop {next_hop or 'direct'}"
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
            scope_tag=scope_tag,
            summary=summary,
            raw_excerpt=envelope.raw_line or summary,
            attributes={
                "protocol": protocol,
                "prefix": prefix,
                "peer_asn": peer_asn,
                "as_path": p.get("as_path", []),
                "next_hop": next_hop,
                "origin_changed": origin_changed,
                "metric_delta": metric_delta,
                "novel_peer": bool(p.get("novel_peer", False)),
            },
            ticket_id=p.get("ticket_id"),
            scenario_tag=p.get("scenario_tag"),
        )
