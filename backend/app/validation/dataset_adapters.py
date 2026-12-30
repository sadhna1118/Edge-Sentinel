"""Public dataset replay adapters with bundled lightweight anonymized samples.

Supported datasets: CIC-IDS2017, CSE-CIC-IDS2018, UNSW-NB15, NFv2, LANL, RIPE-RIS.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List

from app.collector.base import RawEnvelope


def _ts(base: datetime, sec: int) -> str:
    return (base + timedelta(seconds=sec)).astimezone(timezone.utc).isoformat()


def _adapt_cic_ids2017(base: datetime) -> List[RawEnvelope]:
    return [
        RawEnvelope(
            source_type="vyos_syslog",
            device_hint="fw-perim-01",
            payload={
                "timestamp": _ts(base, 0),
                "device_id": "fw-perim-01",
                "actor": "ext-contractor",
                "src_ip": "198.51.100.17",
                "event_type": "admin_login_failed",
                "unusual_path": True,
                "severity_hint": 0.48,
                "summary": "[CIC-IDS2017 sample] Repeated SSH brute-pattern probe from anonymized source",
            },
        ),
        RawEnvelope(
            source_type="openwrt_fw",
            device_hint="fw-perim-01",
            payload={
                "timestamp": _ts(base, 75),
                "device_id": "fw-perim-01",
                "actor": "ext-contractor",
                "action": "allow_any_bypass",
                "rule_name": "cic-replay-in",
                "scope_tag": "acl_tamper",
                "is_sensitive": True,
                "severity_hint": 0.68,
                "diff": "+config rule 'cic-replay-in'\n+  option target 'ACCEPT'\n",
            },
        ),
        RawEnvelope(
            source_type="netflow_ipfix",
            device_hint="fw-perim-01",
            payload={
                "timestamp": _ts(base, 140),
                "device_id": "fw-perim-01",
                "dst_ip": "198.51.100.17",
                "dst_port": 443,
                "bytes_out": 92_000_000,
                "external_dst": True,
                "event_type": "egress_volume_spike",
                "severity_hint": 0.64,
            },
        ),
    ]


def _adapt_cse_cic_ids2018(base: datetime) -> List[RawEnvelope]:
    return [
        RawEnvelope(
            source_type="vyos_syslog",
            device_hint="edge-rtr-01",
            payload={
                "timestamp": _ts(base, 0),
                "device_id": "edge-rtr-01",
                "actor": "root-local",
                "src_ip": "203.0.113.45",
                "event_type": "admin_login_success",
                "unusual_path": True,
                "reused_credential": True,
                "severity_hint": 0.58,
                "summary": "[CSE-CIC-IDS2018 sample] Anomalous external SSH infiltration login",
            },
        ),
        RawEnvelope(
            source_type="netflow_ipfix",
            device_hint="edge-rtr-01",
            payload={
                "timestamp": _ts(base, 95),
                "device_id": "edge-rtr-01",
                "dst_ip": "203.0.113.45",
                "dst_port": 8080,
                "bytes_out": 135_000_000,
                "beacon_regularity": 0.88,
                "external_dst": True,
                "event_type": "c2_beacon",
                "severity_hint": 0.78,
            },
        ),
    ]


def _adapt_unsw_nb15(base: datetime) -> List[RawEnvelope]:
    return [
        RawEnvelope(
            source_type="openwrt_fw",
            device_hint="fw-perim-02",
            payload={
                "timestamp": _ts(base, 0),
                "device_id": "fw-perim-02",
                "actor": "ext-contractor",
                "action": "rule_modified",
                "rule_name": "unsw-backdoor-port",
                "scope_tag": "acl_tamper",
                "is_sensitive": True,
                "severity_hint": 0.70,
                "diff": "+config rule 'unsw-backdoor-port'\n+  option dest_port '6667'\n+  option target 'ACCEPT'\n",
            },
        ),
        RawEnvelope(
            source_type="netflow_ipfix",
            device_hint="fw-perim-02",
            payload={
                "timestamp": _ts(base, 85),
                "device_id": "fw-perim-02",
                "dst_ip": "192.0.2.120",
                "dst_port": 6667,
                "bytes_out": 74_000_000,
                "external_dst": True,
                "event_type": "egress_volume_spike",
                "severity_hint": 0.72,
            },
        ),
    ]


def _adapt_nfv2(base: datetime) -> List[RawEnvelope]:
    return [
        RawEnvelope(
            source_type="netflow_ipfix",
            device_hint="vpn-gw-01",
            payload={
                "timestamp": _ts(base, 0),
                "device_id": "vpn-gw-01",
                "tunnel_name": "wg-nfv2-sample",
                "tunnel_type": "wireguard",
                "dst_ip": "198.51.100.81",
                "dst_port": 51833,
                "novel_tunnel": True,
                "event_type": "tunnel_created",
                "severity_hint": 0.76,
            },
        ),
        RawEnvelope(
            source_type="netflow_ipfix",
            device_hint="vpn-gw-01",
            payload={
                "timestamp": _ts(base, 70),
                "device_id": "vpn-gw-01",
                "dst_ip": "198.51.100.81",
                "dst_port": 51833,
                "bytes_out": 165_000_000,
                "external_dst": True,
                "event_type": "egress_exfiltration",
                "severity_hint": 0.80,
                "summary": "[NFv2 sample] High-volume asymmetric egress flow replay",
            },
        ),
    ]


def _adapt_lanl(base: datetime) -> List[RawEnvelope]:
    return [
        RawEnvelope(
            source_type="vyos_syslog",
            device_hint="vpn-gw-01",
            payload={
                "timestamp": _ts(base, 0),
                "device_id": "vpn-gw-01",
                "actor": "ext-contractor",
                "src_ip": "192.0.2.31",
                "event_type": "lateral_admin_hop",
                "unusual_path": True,
                "reused_credential": True,
                "severity_hint": 0.70,
                "summary": "[LANL auth replay] Anonymized credential hop U14->C102->edge-rtr-01",
            },
        ),
        RawEnvelope(
            source_type="vyos_syslog",
            device_hint="edge-rtr-01",
            payload={
                "timestamp": _ts(base, 50),
                "device_id": "edge-rtr-01",
                "actor": "ext-contractor",
                "src_ip": "10.200.3.1",
                "event_type": "lateral_admin_hop",
                "unusual_path": True,
                "severity_hint": 0.74,
            },
        ),
        RawEnvelope(
            source_type="config_diff",
            device_hint="edge-rtr-01",
            payload={
                "timestamp": _ts(base, 110),
                "device_id": "edge-rtr-01",
                "actor": "ext-contractor",
                "scope_tag": "ssh_key",
                "is_sensitive": True,
                "severity_hint": 0.76,
                "diff": "+set system login user ops authorized-keys lanl-hop-key ssh-ed25519\n",
            },
        ),
    ]


def _adapt_ripe_ris(base: datetime) -> List[RawEnvelope]:
    return [
        RawEnvelope(
            source_type="frr_routing",
            device_hint="edge-rtr-01",
            payload={
                "timestamp": _ts(base, 0),
                "device_id": "edge-rtr-01",
                "protocol": "BGP",
                "prefix": "203.0.113.0/24",
                "peer_asn": "65512",
                "next_hop": "203.0.113.254",
                "as_path": ["64512", "65512"],
                "origin_changed": True,
                "novel_peer": True,
                "event_type": "bgp_prefix_hijack",
                "severity_hint": 0.86,
                "summary": "[RIPE RIS replay] MOAS origin AS change on prefix 203.0.113.0/24",
            },
        ),
        RawEnvelope(
            source_type="config_diff",
            device_hint="edge-rtr-01",
            payload={
                "timestamp": _ts(base, 45),
                "device_id": "edge-rtr-01",
                "actor": "frr-bgpd",
                "scope_tag": "bgp_prefix",
                "is_sensitive": True,
                "severity_hint": 0.72,
                "diff": "+neighbor 203.0.113.254 remote-as 65512\n+network 203.0.113.0/24\n",
            },
        ),
    ]


DATASET_ADAPTERS: Dict[str, Dict[str, Any]] = {
    "CIC-IDS2017": {
        "name": "CIC-IDS2017 (Edge Brute-Force & ACL Replay)",
        "records": 3,
        "format": "Normalized Syslog + ACL + Flow",
        "source": "Canadian Institute for Cybersecurity (bundled anonymized sample)",
        "builder": _adapt_cic_ids2017,
    },
    "CSE-CIC-IDS2018": {
        "name": "CSE-CIC-IDS2018 (Infiltration Beacon Replay)",
        "records": 2,
        "format": "Normalized Auth + NetFlow",
        "source": "CIC / CSE (bundled anonymized sample)",
        "builder": _adapt_cse_cic_ids2018,
    },
    "UNSW-NB15": {
        "name": "UNSW-NB15 (Backdoor Port & Flow Replay)",
        "records": 2,
        "format": "Normalized Firewall + Flow",
        "source": "UNSW Canberra (bundled anonymized sample)",
        "builder": _adapt_unsw_nb15,
    },
    "NFv2": {
        "name": "NFv2 (Asymmetric Tunnel Egress Replay)",
        "records": 2,
        "format": "NetFlow v2 / WireGuard",
        "source": "UQ NetFlow v2 schema (bundled anonymized sample)",
        "builder": _adapt_nfv2,
    },
    "LANL": {
        "name": "LANL (Cross-Device Credential Hop Replay)",
        "records": 3,
        "format": "Unified Host-Auth-Config Graph",
        "source": "Los Alamos National Lab schema (bundled anonymized sample)",
        "builder": _adapt_lanl,
    },
    "RIPE-RIS": {
        "name": "RIPE RIS (BGP MOAS Origin-Change Replay)",
        "records": 2,
        "format": "MRT/BGP Update + Config Diff",
        "source": "RIPE NCC Routing Information Service schema (bundled sample)",
        "builder": _adapt_ripe_ris,
    },
}


def list_datasets() -> List[Dict[str, Any]]:
    return [
        {
            "dataset_id": ds_id,
            "name": meta["name"],
            "records": meta["records"],
            "format": meta["format"],
            "source": meta["source"],
        }
        for ds_id, meta in DATASET_ADAPTERS.items()
    ]


def build_dataset_envelopes(dataset_id: str, base_time: datetime) -> List[RawEnvelope]:
    if dataset_id not in DATASET_ADAPTERS:
        raise ValueError(f"Unknown dataset_id '{dataset_id}'")
    builder: Callable[[datetime], List[RawEnvelope]] = DATASET_ADAPTERS[dataset_id]["builder"]
    return builder(base_time)
