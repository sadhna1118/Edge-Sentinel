"""Unit tests for vendor-neutral parser registry, all 6 parsers, and One-Clock/One-Identity normalizer."""

from __future__ import annotations

from app.collector.base import BaseParser, ParsedSignal, RawEnvelope
from app.collector.normalizer import parse_to_utc, resolve_actor_id, resolve_device_id
from app.collector.registry import ParserRegistry, build_default_registry


def test_default_registry_loads_six_parsers():
    registry = build_default_registry()
    names = {p["parser_name"] for p in registry.list_parsers()}
    assert names == {
        "vyos_syslog",
        "config_diff",
        "netflow_ipfix",
        "frr_routing",
        "openwrt_fw",
        "ticket_feed",
    }


def test_one_clock_and_one_identity_normalization():
    dt_iso, _ = parse_to_utc("2026-12-30T17:30:00+05:30")
    assert dt_iso.isoformat() == "2026-12-30T12:00:00+00:00"

    dt_epoch, _ = parse_to_utc("1798632000")
    assert dt_epoch.tzinfo is not None

    assert resolve_device_id("edge-rtr-01.edgesentinel.lab") == "edge-rtr-01"
    assert resolve_device_id("10.200.3.1") == "vpn-gw-01"
    assert resolve_actor_id("root@jump-01") == "root-local"
    assert resolve_actor_id("sadhna.lead") == "sadhna.netops"


def test_all_six_parsers_parse_and_normalize():
    reg = build_default_registry()

    e1 = reg.parse_and_normalize(
        RawEnvelope(
            source_type="vyos_syslog",
            raw_line="Dec 30 12:15:02 vyos-border-1 sshd[2411]: Accepted publickey for sadhna from 10.200.10.5 port 55211",
        )
    )
    assert e1.device_id == "edge-rtr-01"
    assert e1.actor_id == "sadhna.netops"
    assert e1.plane == "auth"
    assert e1.event_type == "admin_login_success"

    e2 = reg.parse_and_normalize(
        RawEnvelope(
            source_type="config_diff",
            payload={"device_id": "10.200.3.1", "diff": "+[Interface wg-rogue0]\n+Endpoint = 203.0.113.10:51820\n"},
        )
    )
    assert e2.device_id == "vpn-gw-01"
    assert e2.plane == "config"
    assert e2.scope_tag == "wireguard_tunnel"

    e3 = reg.parse_and_normalize(
        RawEnvelope(
            source_type="netflow_ipfix",
            payload={"device_id": "vpn-01", "tunnel_name": "wg-rogue0", "dst_ip": "203.0.113.10", "novel_tunnel": True},
        )
    )
    assert e3.plane == "tunnel"
    assert e3.device_id == "vpn-gw-01"

    e4 = reg.parse_and_normalize(
        RawEnvelope(
            source_type="frr_routing",
            payload={"device_id": "rtr-01", "protocol": "BGP", "prefix": "198.51.100.0/24", "peer_asn": "65509", "origin_changed": True},
        )
    )
    assert e4.plane == "routing"
    assert e4.severity_hint >= 0.75

    e5 = reg.parse_and_normalize(
        RawEnvelope(
            source_type="openwrt_fw",
            payload={"device_id": "openwrt-fw-1", "action": "allow_any_bypass", "rule_name": "tmp-999"},
        )
    )
    assert e5.device_id == "fw-perim-01"
    assert e5.scope_tag == "acl_tamper"

    e6 = reg.parse_and_normalize(
        RawEnvelope(
            source_type="ticket_feed",
            payload={"ticket_id": "CHG-101", "device_id": "rtr-02", "actor": "sadhna", "allowed_scopes": ["ntp_update"]},
        )
    )
    assert e6.plane == "ticket"
    assert e6.device_id == "edge-rtr-02"


def test_plugin_registry_extensibility():
    class DummyVendorParser(BaseParser):
        parser_name = "acme_sdwan"
        vendor = "Acme SD-WAN"
        supported_source_types = ("acme_sdwan",)
        plane = "flow"
        description = "Demo plugin vendor parser."

        def can_parse(self, envelope: RawEnvelope) -> bool:
            return envelope.source_type == "acme_sdwan"

        def parse(self, envelope: RawEnvelope) -> ParsedSignal:
            return ParsedSignal(
                parser_name=self.parser_name,
                vendor=self.vendor,
                plane=self.plane,
                event_type="sdwan_sla_drop",
                raw_timestamp="2026-12-30T12:00:00Z",
                device_ref="edge-rtr-01",
                actor_ref="data-plane",
                severity_hint=0.3,
                scope_tag="network_flow",
                summary="SD-WAN path shift",
                raw_excerpt="acme event",
            )

    reg = ParserRegistry()
    reg.register(DummyVendorParser())
    parsed = reg.parse_and_normalize(RawEnvelope(source_type="acme_sdwan"))
    assert parsed.parser_name == "acme_sdwan"
