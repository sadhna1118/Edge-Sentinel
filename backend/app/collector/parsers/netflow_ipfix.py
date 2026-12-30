"""NetFlow/IPFIX egress flow & WireGuard/IPsec/GRE tunnel event parser."""

from __future__ import annotations

from app.collector.base import BaseParser, ParsedSignal, RawEnvelope


class NetFlowIPFIXParser(BaseParser):
    parser_name = "netflow_ipfix"
    vendor = "NetFlow v9 / IPFIX / WireGuard"
    supported_source_types = ("netflow_ipfix", "netflow", "ipfix", "tunnel_event", "wireguard")
    plane = "flow"
    description = "Parses NetFlow/IPFIX egress telemetry, DNS anomalies, and WireGuard/IPsec/GRE tunnel lifecycle events."
    version = "1.1.0"

    def can_parse(self, envelope: RawEnvelope) -> bool:
        return envelope.source_type.lower() in self.supported_source_types

    def parse(self, envelope: RawEnvelope) -> ParsedSignal:
        p = envelope.payload
        src_type = envelope.source_type.lower()
        event_type = str(p.get("event_type") or "")
        tunnel_name = str(p.get("tunnel_name") or p.get("interface") or "")
        bytes_out = int(p.get("bytes_out") or 0)
        dst_ip = str(p.get("dst_ip") or "")
        dst_port = int(p.get("dst_port") or 0)

        is_tunnel = (
            src_type in {"tunnel_event", "wireguard"}
            or bool(tunnel_name)
            or "tunnel" in event_type
            or "wireguard" in event_type
            or "ipsec" in event_type
            or "gre" in event_type
        )
        plane = "tunnel" if is_tunnel else "flow"

        if not event_type:
            if is_tunnel:
                event_type = "tunnel_created"
            elif bytes_out > 50_000_000:
                event_type = "egress_volume_spike"
            else:
                event_type = "egress_flow"

        severity = float(p.get("severity_hint", 0.0))
        if severity == 0.0:
            if is_tunnel:
                severity = 0.72 if p.get("novel_tunnel", True) else 0.20
            elif event_type in {"c2_beacon", "dns_tunneling", "egress_exfiltration"}:
                severity = 0.76
            elif bytes_out >= 150_000_000:
                severity = 0.72
            elif bytes_out >= 30_000_000:
                severity = 0.50
            else:
                severity = 0.14

        scope_tag = str(
            p.get("scope_tag")
            or ("wireguard_tunnel" if is_tunnel else ("egress_exfiltration" if bytes_out >= 80_000_000 else "network_flow"))
        )
        device = str(p.get("device_id") or envelope.device_hint or "vpn-gw-01")
        actor = str(p.get("actor") or "data-plane")

        if is_tunnel:
            summary = str(p.get("summary") or f"Tunnel event {tunnel_name or 'wg0'} -> {dst_ip or 'peer'} ({event_type})")
        else:
            mb = round(bytes_out / 1_000_000, 2)
            summary = str(p.get("summary") or f"Egress flow {mb} MB to {dst_ip or 'external'}:{dst_port or 443} ({event_type})")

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
                "src_ip": str(p.get("src_ip") or ""),
                "dst_ip": dst_ip,
                "dst_port": dst_port,
                "proto": str(p.get("proto") or "UDP" if is_tunnel else "TCP"),
                "bytes_out": bytes_out,
                "bytes_in": int(p.get("bytes_in") or 0),
                "packets": int(p.get("packets") or 0),
                "tunnel_name": tunnel_name,
                "tunnel_type": str(p.get("tunnel_type") or ("wireguard" if is_tunnel else "")),
                "novel_tunnel": bool(p.get("novel_tunnel", False)),
                "external_dst": bool(p.get("external_dst", dst_ip.startswith(("198.51.100.", "203.0.113.", "192.0.2.")))),
                "beacon_regularity": float(p.get("beacon_regularity", 0.0)),
                "dns_entropy": float(p.get("dns_entropy", 0.0)),
            },
            ticket_id=p.get("ticket_id"),
            scenario_tag=p.get("scenario_tag"),
        )
