"""10 Zero-Day Attack Scenarios (ATK-01..10) + 10 Legitimate Admin Scenarios (LEG-01..10).

Strict ethical safety: purely benign sandboxed telemetry simulation using RFC 5737
documentation IPs (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and internal lab CIDRs.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List

from app.collector.base import RawEnvelope


@dataclass(frozen=True)
class ScenarioSpec:
    scenario_id: str
    category: str  # "attack" or "legitimate"
    name: str
    family: str
    device_id: str
    description: str
    expected_incident: bool
    expected_ticket_violation: bool
    expected_suppressed: bool
    recommended_action: str
    builder: Callable[[datetime], List[RawEnvelope]]


def _iso(base: datetime, offset_sec: int) -> str:
    return (base + timedelta(seconds=offset_sec)).astimezone(timezone.utc).isoformat()


# ---------------------------------------------------------------------------
# 10 Zero-Day Attack Scenarios (Strictly Synthetic RFC 5737 Lab Telemetry)
# ---------------------------------------------------------------------------

def _atk_01(base: datetime) -> List[RawEnvelope]:
    return [
        RawEnvelope(
            source_type="vyos_syslog",
            device_hint="fw-perim-01",
            payload={
                "timestamp": _iso(base, 0),
                "device_id": "fw-perim-01",
                "actor": "ext-contractor",
                "src_ip": "198.51.100.41",
                "event_type": "admin_login_success",
                "session_id": "sess-atk01",
                "reused_credential": True,
                "unusual_path": True,
                "off_hours": True,
                "severity_hint": 0.62,
                "summary": "Admin SSH login with reused credential from unusual source 198.51.100.41",
            },
        ),
        RawEnvelope(
            source_type="openwrt_fw",
            device_hint="fw-perim-01",
            payload={
                "timestamp": _iso(base, 95),
                "device_id": "fw-perim-01",
                "actor": "ext-contractor",
                "action": "allow_any_bypass",
                "rule_name": "rule-999-temp",
                "zone": "wan",
                "dst_port": "22,8443",
                "scope_tag": "acl_tamper",
                "is_sensitive": True,
                "severity_hint": 0.78,
                "diff": "--- a/firewall\n+++ b/firewall\n@@ -8,2 +8,6 @@\n+config rule 'rule-999-temp'\n+  option src 'wan'\n+  option proto 'tcp'\n+  option dest_port '8443'\n+  option target 'ACCEPT'\n",
                "summary": "Unticketed ACL tamper allowing WAN TCP/8443 bypass on fw-perim-01",
            },
        ),
        RawEnvelope(
            source_type="netflow_ipfix",
            device_hint="fw-perim-01",
            payload={
                "timestamp": _iso(base, 210),
                "device_id": "fw-perim-01",
                "src_ip": "10.200.2.1",
                "dst_ip": "203.0.113.55",
                "dst_port": 8443,
                "bytes_out": 68_000_000,
                "external_dst": True,
                "event_type": "egress_volume_spike",
                "severity_hint": 0.66,
            },
        ),
    ]


def _atk_02(base: datetime) -> List[RawEnvelope]:
    return [
        RawEnvelope(
            source_type="vyos_syslog",
            device_hint="edge-rtr-01",
            payload={
                "timestamp": _iso(base, 0),
                "device_id": "edge-rtr-01",
                "actor": "root-local",
                "src_ip": "192.0.2.88",
                "event_type": "privilege_escalation",
                "session_id": "sess-atk02",
                "unusual_path": True,
                "off_hours": True,
                "severity_hint": 0.68,
            },
        ),
        RawEnvelope(
            source_type="config_diff",
            device_hint="edge-rtr-01",
            payload={
                "timestamp": _iso(base, 70),
                "device_id": "edge-rtr-01",
                "actor": "root-local",
                "scope_tag": "backdoor_user",
                "is_sensitive": True,
                "severity_hint": 0.86,
                "diff": "--- a/config.boot\n+++ b/config.boot\n@@ -3,2 +3,5 @@\n+set system login user maint_backdoor authentication public-keys k1 type ssh-ed25519\n+set system login user maint_backdoor level admin\n",
                "summary": "Unticketed config push adding hidden admin backdoor account 'maint_backdoor'",
            },
        ),
        RawEnvelope(
            source_type="netflow_ipfix",
            device_hint="edge-rtr-01",
            payload={
                "timestamp": _iso(base, 180),
                "device_id": "edge-rtr-01",
                "src_ip": "10.200.1.1",
                "dst_ip": "198.51.100.90",
                "dst_port": 2222,
                "bytes_out": 24_000_000,
                "external_dst": True,
                "event_type": "egress_flow",
                "severity_hint": 0.56,
            },
        ),
    ]


def _atk_03(base: datetime) -> List[RawEnvelope]:
    return [
        RawEnvelope(
            source_type="vyos_syslog",
            device_hint="vpn-gw-01",
            payload={
                "timestamp": _iso(base, 0),
                "device_id": "vpn-gw-01",
                "actor": "root-local",
                "src_ip": "198.51.100.24",
                "event_type": "admin_login_success",
                "session_id": "sess-rogue-303",
                "unusual_path": True,
                "reused_credential": True,
                "off_hours": True,
                "severity_hint": 0.60,
                "summary": "Off-hours root SSH login from unseen path 198.51.100.24 on vpn-gw-01",
            },
        ),
        RawEnvelope(
            source_type="config_diff",
            device_hint="vpn-gw-01",
            payload={
                "timestamp": _iso(base, 65),
                "device_id": "vpn-gw-01",
                "actor": "root-local",
                "scope_tag": "wireguard_tunnel",
                "is_sensitive": True,
                "severity_hint": 0.80,
                "diff": "--- a/wg-corp0.conf\n+++ b/wg-corp0.conf\n@@ -6,2 +6,7 @@\n+[Interface wg-rogue0]\n+ListenPort = 51999\n+[Peer]\n+Endpoint = 203.0.113.77:51999\n+AllowedIPs = 0.0.0.0/0\n",
                "summary": "Unticketed WireGuard interface wg-rogue0 peering with 203.0.113.77",
            },
        ),
        RawEnvelope(
            source_type="netflow_ipfix",
            device_hint="vpn-gw-01",
            payload={
                "timestamp": _iso(base, 120),
                "device_id": "vpn-gw-01",
                "tunnel_name": "wg-rogue0",
                "tunnel_type": "wireguard",
                "dst_ip": "203.0.113.77",
                "dst_port": 51999,
                "novel_tunnel": True,
                "event_type": "tunnel_created",
                "severity_hint": 0.82,
            },
        ),
        RawEnvelope(
            source_type="netflow_ipfix",
            device_hint="vpn-gw-01",
            payload={
                "timestamp": _iso(base, 195),
                "device_id": "vpn-gw-01",
                "src_ip": "10.200.3.1",
                "dst_ip": "203.0.113.77",
                "dst_port": 51999,
                "bytes_out": 148_000_000,
                "external_dst": True,
                "event_type": "egress_volume_spike",
                "severity_hint": 0.78,
                "summary": "Covert egress surge (148 MB) over rogue tunnel wg-rogue0",
            },
        ),
    ]


def _atk_04(base: datetime) -> List[RawEnvelope]:
    return [
        RawEnvelope(
            source_type="vyos_syslog",
            device_hint="edge-rtr-01",
            payload={
                "timestamp": _iso(base, 0),
                "device_id": "edge-rtr-01",
                "actor": "ext-contractor",
                "src_ip": "203.0.113.19",
                "event_type": "admin_login_success",
                "session_id": "sess-bgp-404",
                "unusual_path": True,
                "severity_hint": 0.58,
            },
        ),
        RawEnvelope(
            source_type="config_diff",
            device_hint="edge-rtr-01",
            payload={
                "timestamp": _iso(base, 55),
                "device_id": "edge-rtr-01",
                "actor": "ext-contractor",
                "scope_tag": "bgp_prefix",
                "is_sensitive": True,
                "severity_hint": 0.76,
                "diff": "--- a/frr.conf\n+++ b/frr.conf\n@@ -4,2 +4,4 @@\n+neighbor 198.51.100.250 remote-as 65509\n+network 198.51.100.0/24\n",
                "summary": "Unticketed BGP neighbor and prefix injection on edge-rtr-01",
            },
        ),
        RawEnvelope(
            source_type="frr_routing",
            device_hint="edge-rtr-01",
            payload={
                "timestamp": _iso(base, 115),
                "device_id": "edge-rtr-01",
                "protocol": "BGP",
                "prefix": "198.51.100.0/24",
                "peer_asn": "65509",
                "next_hop": "198.51.100.250",
                "as_path": ["64512", "65509"],
                "origin_changed": True,
                "novel_peer": True,
                "event_type": "bgp_prefix_hijack",
                "severity_hint": 0.88,
            },
        ),
        RawEnvelope(
            source_type="netflow_ipfix",
            device_hint="edge-rtr-01",
            payload={
                "timestamp": _iso(base, 185),
                "device_id": "edge-rtr-01",
                "dst_ip": "198.51.100.250",
                "dst_port": 443,
                "bytes_out": 95_000_000,
                "external_dst": True,
                "event_type": "egress_volume_spike",
                "severity_hint": 0.68,
            },
        ),
    ]


def _atk_05(base: datetime) -> List[RawEnvelope]:
    return [
        RawEnvelope(
            source_type="vyos_syslog",
            device_hint="fw-perim-02",
            payload={
                "timestamp": _iso(base, 0),
                "device_id": "fw-perim-02",
                "actor": "root-local",
                "src_ip": "192.0.2.44",
                "event_type": "privilege_escalation",
                "session_id": "sess-exfil-505",
                "unusual_path": True,
                "off_hours": True,
                "severity_hint": 0.66,
            },
        ),
        RawEnvelope(
            source_type="config_diff",
            device_hint="fw-perim-02",
            payload={
                "timestamp": _iso(base, 80),
                "device_id": "fw-perim-02",
                "actor": "root-local",
                "scope_tag": "acl_tamper",
                "is_sensitive": True,
                "severity_hint": 0.72,
                "diff": "--- a/firewall\n+++ b/firewall\n@@ -6,1 +6,4 @@\n+config rule 'rule-999-egress'\n+  option dest_port '4444'\n+  option target 'ACCEPT'\n",
                "summary": "Temporary staging rule opening outbound TCP/4444 on fw-perim-02",
            },
        ),
        RawEnvelope(
            source_type="netflow_ipfix",
            device_hint="fw-perim-02",
            payload={
                "timestamp": _iso(base, 190),
                "device_id": "fw-perim-02",
                "dst_ip": "203.0.113.200",
                "dst_port": 4444,
                "bytes_out": 280_000_000,
                "external_dst": True,
                "event_type": "egress_exfiltration",
                "scope_tag": "egress_exfiltration",
                "severity_hint": 0.88,
                "summary": "Appliance data staging followed by 280 MB outbound exfiltration",
            },
        ),
    ]


def _atk_06(base: datetime) -> List[RawEnvelope]:
    """Ticket-piggybacking abuse: approved NTP ticket abused to spin up rogue WireGuard + SSH key."""
    ticket_id = "CHG-NTP-2041"
    return [
        RawEnvelope(
            source_type="ticket_feed",
            device_hint="vpn-gw-02",
            payload={
                "timestamp": _iso(base, -120),
                "ticket_id": ticket_id,
                "title": "Routine NTP Server Synchronization Update",
                "device_id": "vpn-gw-02",
                "actor_id": "ext-contractor",
                "team": "netops",
                "allowed_scopes": ["ntp_update"],
                "status": "approved",
                "window_start": _iso(base, -600),
                "window_end": _iso(base, 1800),
                "description": "Update NTP pool address only. No tunnel or SSH key changes permitted.",
            },
        ),
        RawEnvelope(
            source_type="vyos_syslog",
            device_hint="vpn-gw-02",
            payload={
                "timestamp": _iso(base, 0),
                "device_id": "vpn-gw-02",
                "actor": "ext-contractor",
                "src_ip": "198.51.100.12",
                "ticket_id": ticket_id,
                "event_type": "admin_login_success",
                "session_id": "sess-piggy-606",
                "severity_hint": 0.28,
                "summary": "Contractor login referencing approved NTP ticket CHG-NTP-2041",
            },
        ),
        RawEnvelope(
            source_type="config_diff",
            device_hint="vpn-gw-02",
            payload={
                "timestamp": _iso(base, 65),
                "device_id": "vpn-gw-02",
                "actor": "ext-contractor",
                "ticket_id": ticket_id,
                "scope_tag": "wireguard_tunnel",
                "is_sensitive": True,
                "severity_hint": 0.80,
                "diff": "--- a/ipsec.conf\n+++ b/ipsec.conf\n@@ -4,1 +4,6 @@\n+set system login user ops authorized-keys stealth-key ssh-ed25519\n+[Interface wg-stealth]\n+ListenPort = 51888\n+Endpoint = 192.0.2.210:51888\n",
                "summary": "OUT-OF-SCOPE piggybacking under CHG-NTP-2041: stealth SSH key & wg-stealth tunnel",
            },
        ),
        RawEnvelope(
            source_type="netflow_ipfix",
            device_hint="vpn-gw-02",
            payload={
                "timestamp": _iso(base, 130),
                "device_id": "vpn-gw-02",
                "ticket_id": ticket_id,
                "tunnel_name": "wg-stealth",
                "tunnel_type": "wireguard",
                "dst_ip": "192.0.2.210",
                "dst_port": 51888,
                "novel_tunnel": True,
                "scope_tag": "wireguard_tunnel",
                "event_type": "tunnel_created",
                "severity_hint": 0.82,
            },
        ),
    ]


def _atk_07(base: datetime) -> List[RawEnvelope]:
    return [
        RawEnvelope(
            source_type="vyos_syslog",
            device_hint="edge-rtr-02",
            payload={
                "timestamp": _iso(base, 0),
                "device_id": "edge-rtr-02",
                "actor": "root-local",
                "src_ip": "192.0.2.99",
                "event_type": "admin_login_success",
                "session_id": "sess-fw-707",
                "unusual_path": True,
                "severity_hint": 0.62,
            },
        ),
        RawEnvelope(
            source_type="config_diff",
            device_hint="edge-rtr-02",
            payload={
                "timestamp": _iso(base, 90),
                "device_id": "edge-rtr-02",
                "actor": "root-local",
                "scope_tag": "firmware_tamper",
                "is_sensitive": True,
                "severity_hint": 0.84,
                "diff": "--- a/boot.cfg\n+++ b/boot.cfg\n@@ -1,2 +1,4 @@\n+set system image default-boot unsigned-custom-1.4.x\n+set system firmware verify-signature disable\n",
                "summary": "Unsigned firmware image staged on cold-start router edge-rtr-02",
            },
        ),
        RawEnvelope(
            source_type="netflow_ipfix",
            device_hint="edge-rtr-02",
            payload={
                "timestamp": _iso(base, 240),
                "device_id": "edge-rtr-02",
                "dst_ip": "203.0.113.144",
                "dst_port": 443,
                "bytes_out": 42_000_000,
                "beacon_regularity": 0.94,
                "external_dst": True,
                "event_type": "c2_beacon",
                "scope_tag": "c2_beacon",
                "severity_hint": 0.84,
                "summary": "Periodic synthetic C2 heartbeat beacon detected (regularity 0.94)",
            },
        ),
    ]


def _atk_08(base: datetime) -> List[RawEnvelope]:
    return [
        RawEnvelope(
            source_type="vyos_syslog",
            device_hint="vpn-gw-01",
            payload={
                "timestamp": _iso(base, 0),
                "device_id": "vpn-gw-01",
                "actor": "ext-contractor",
                "src_ip": "198.51.100.66",
                "event_type": "lateral_admin_hop",
                "session_id": "sess-lat-808",
                "unusual_path": True,
                "reused_credential": True,
                "severity_hint": 0.72,
            },
        ),
        RawEnvelope(
            source_type="vyos_syslog",
            device_hint="edge-rtr-01",
            payload={
                "timestamp": _iso(base, 55),
                "device_id": "edge-rtr-01",
                "actor": "ext-contractor",
                "src_ip": "10.200.3.1",
                "event_type": "lateral_admin_hop",
                "session_id": "sess-lat-809",
                "unusual_path": True,
                "severity_hint": 0.76,
                "summary": "Cross-device management pivot from vpn-gw-01 to edge-rtr-01",
            },
        ),
        RawEnvelope(
            source_type="config_diff",
            device_hint="edge-rtr-01",
            payload={
                "timestamp": _iso(base, 110),
                "device_id": "edge-rtr-01",
                "actor": "ext-contractor",
                "scope_tag": "ssh_key",
                "is_sensitive": True,
                "severity_hint": 0.80,
                "diff": "--- a/config.boot\n+++ b/config.boot\n@@ -2,1 +2,3 @@\n+set system login user netops-admin authorized-keys pivot-key ssh-rsa\n",
                "summary": "Persistence SSH key planted after lateral management pivot",
            },
        ),
        RawEnvelope(
            source_type="netflow_ipfix",
            device_hint="edge-rtr-01",
            payload={
                "timestamp": _iso(base, 165),
                "device_id": "edge-rtr-01",
                "dst_ip": "198.51.100.66",
                "dst_port": 8080,
                "bytes_out": 56_000_000,
                "external_dst": True,
                "event_type": "egress_volume_spike",
                "severity_hint": 0.64,
            },
        ),
    ]


def _atk_09(base: datetime) -> List[RawEnvelope]:
    return [
        RawEnvelope(
            source_type="vyos_syslog",
            device_hint="edge-rtr-02",
            payload={
                "timestamp": _iso(base, 0),
                "device_id": "edge-rtr-02",
                "actor": "root-local",
                "src_ip": "203.0.113.11",
                "event_type": "admin_login_success",
                "session_id": "sess-ospf-909",
                "unusual_path": True,
                "off_hours": True,
                "severity_hint": 0.60,
            },
        ),
        RawEnvelope(
            source_type="frr_routing",
            device_hint="edge-rtr-02",
            payload={
                "timestamp": _iso(base, 65),
                "device_id": "edge-rtr-02",
                "protocol": "OSPF",
                "prefix": "10.200.0.0/16",
                "next_hop": "203.0.113.11",
                "metric_delta": -950,
                "origin_changed": True,
                "event_type": "ospf_metric_poisoning",
                "scope_tag": "ospf_metric",
                "severity_hint": 0.80,
                "summary": "OSPF metric poisoned (-950) redirecting internal subnet via 203.0.113.11",
            },
        ),
        RawEnvelope(
            source_type="netflow_ipfix",
            device_hint="edge-rtr-02",
            payload={
                "timestamp": _iso(base, 140),
                "device_id": "edge-rtr-02",
                "dst_ip": "203.0.113.11",
                "dst_port": 443,
                "bytes_out": 82_000_000,
                "external_dst": True,
                "event_type": "egress_volume_spike",
                "severity_hint": 0.68,
            },
        ),
    ]


def _atk_10(base: datetime) -> List[RawEnvelope]:
    return [
        RawEnvelope(
            source_type="config_diff",
            device_hint="fw-perim-01",
            payload={
                "timestamp": _iso(base, 0),
                "device_id": "fw-perim-01",
                "actor": "netops-admin",
                "scope_tag": "acl_change",
                "config_drift": True,
                "is_sensitive": True,
                "severity_hint": 0.62,
                "diff": "--- a/dns.conf\n+++ b/dns.conf\n@@ -2,1 +2,4 @@\n+option dns_forward_external '198.51.100.53'\n+option log_dns_queries '0'\n",
                "summary": "Low-and-slow DNS forwarding drift suppressing query logging",
            },
        ),
        RawEnvelope(
            source_type="vyos_syslog",
            device_hint="fw-perim-01",
            payload={
                "timestamp": _iso(base, 900),
                "device_id": "fw-perim-01",
                "actor": "netops-admin",
                "src_ip": "192.0.2.15",
                "off_hours": True,
                "unusual_path": True,
                "event_type": "admin_login_success",
                "session_id": "sess-dns-1010",
                "severity_hint": 0.56,
            },
        ),
        RawEnvelope(
            source_type="netflow_ipfix",
            device_hint="fw-perim-01",
            payload={
                "timestamp": _iso(base, 1400),
                "device_id": "fw-perim-01",
                "dst_ip": "198.51.100.53",
                "dst_port": 53,
                "proto": "UDP",
                "bytes_out": 54_000_000,
                "dns_entropy": 4.45,
                "external_dst": True,
                "event_type": "dns_tunneling",
                "scope_tag": "dns_tunneling",
                "severity_hint": 0.80,
                "summary": "Off-hours high-entropy DNS tunneling (Shannon entropy 4.45)",
            },
        ),
    ]


# ---------------------------------------------------------------------------
# 10 Unusual-but-Legitimate Admin Scenarios (Should Suppress via Tickets!)
# ---------------------------------------------------------------------------

def _make_legit_builder(
    *,
    ticket_id: str,
    title: str,
    device_id: str,
    actor: str,
    team: str,
    allowed_scopes: List[str],
    second_source: str,
    second_payload: Dict[str, Any],
    flow_bytes: int = 8_000_000,
    off_hours: bool = False,
) -> Callable[[datetime], List[RawEnvelope]]:
    def _build(base: datetime) -> List[RawEnvelope]:
        return [
            RawEnvelope(
                source_type="ticket_feed",
                device_hint=device_id,
                payload={
                    "timestamp": _iso(base, -120),
                    "ticket_id": ticket_id,
                    "title": title,
                    "device_id": device_id,
                    "actor_id": actor,
                    "team": team,
                    "allowed_scopes": allowed_scopes,
                    "status": "approved",
                    "window_start": _iso(base, -900),
                    "window_end": _iso(base, 3600),
                    "description": f"Approved change ticket {ticket_id}: {title}",
                },
            ),
            RawEnvelope(
                source_type="vyos_syslog",
                device_hint=device_id,
                payload={
                    "timestamp": _iso(base, 0),
                    "device_id": device_id,
                    "actor": actor,
                    "src_ip": "10.200.10.5",
                    "ticket_id": ticket_id,
                    "event_type": "admin_login_success",
                    "scope_tag": "admin_access",
                    "off_hours": off_hours,
                    "severity_hint": 0.30 if off_hours else 0.14,
                    "summary": f"Authorized login by {actor} under ticket {ticket_id}",
                },
            ),
            RawEnvelope(
                source_type=second_source,
                device_hint=device_id,
                payload={
                    "timestamp": _iso(base, 90),
                    "device_id": device_id,
                    "actor": actor,
                    "ticket_id": ticket_id,
                    **second_payload,
                },
            ),
            RawEnvelope(
                source_type="netflow_ipfix",
                device_hint=device_id,
                payload={
                    "timestamp": _iso(base, 210),
                    "device_id": device_id,
                    "src_ip": "10.200.10.5",
                    "dst_ip": "10.200.0.10",
                    "dst_port": 443,
                    "bytes_out": flow_bytes,
                    "external_dst": False,
                    "ticket_id": ticket_id,
                    "scope_tag": "network_flow",
                    "event_type": "egress_flow",
                    "severity_hint": 0.12,
                },
            ),
        ]

    return _build


ATTACK_SCENARIOS: List[ScenarioSpec] = [
    ScenarioSpec("ATK-01", "attack", "Credential Reuse + ACL Tamper", "credential_acl", "fw-perim-01", "Reused contractor credential followed by unticketed WAN TCP/8443 bypass rule.", True, False, False, "ROLLBACK_CONFIG", _atk_01),
    ScenarioSpec("ATK-02", "attack", "Unticketed Config Push + Backdoor User", "backdoor_config", "edge-rtr-01", "Root privilege escalation and unauthorized hidden admin account injection.", True, False, False, "ROLLBACK_CONFIG", _atk_02),
    ScenarioSpec("ATK-03", "attack", "Rogue WireGuard Tunnel + Covert Egress", "rogue_tunnel", "vpn-gw-01", "Login → config diff → wg-rogue0 tunnel → 148 MB covert egress chain.", True, False, False, "CLOSE_ROGUE_TUNNEL", _atk_03),
    ScenarioSpec("ATK-04", "attack", "BGP Prefix Hijack", "bgp_hijack", "edge-rtr-01", "Novel BGP peer AS65509 announcing hijacked origin prefix 198.51.100.0/24.", True, False, False, "REVERT_ROUTE_UPDATE", _atk_04),
    ScenarioSpec("ATK-05", "attack", "Appliance Data Staging + Exfiltration", "data_exfiltration", "fw-perim-02", "Staging ACL modification followed by 280 MB outbound exfiltration.", True, False, False, "ROLLBACK_CONFIG", _atk_05),
    ScenarioSpec("ATK-06", "attack", "Ticket-Piggybacking Scope Abuse", "ticket_piggyback", "vpn-gw-02", "Approved NTP ticket abused to inject stealth SSH key & wg-stealth tunnel.", True, True, False, "CLOSE_ROGUE_TUNNEL", _atk_06),
    ScenarioSpec("ATK-07", "attack", "Firmware Tamper + C2 Beacon", "firmware_c2", "edge-rtr-02", "Cold-start router unsigned firmware boot plus regular C2 heartbeat beacon.", True, False, False, "ROLLBACK_CONFIG", _atk_07),
    ScenarioSpec("ATK-08", "attack", "Cross-Device Lateral Pivot", "lateral_pivot", "edge-rtr-01", "Management hop from vpn-gw-01 to edge-rtr-01 with SSH key persistence.", True, False, False, "ROLLBACK_CONFIG", _atk_08),
    ScenarioSpec("ATK-09", "attack", "OSPF Metric Poisoning", "ospf_poison", "edge-rtr-02", "OSPF metric lowered by -950 diverting internal traffic to unseen next-hop.", True, False, False, "REVERT_ROUTE_UPDATE", _atk_09),
    ScenarioSpec("ATK-10", "attack", "Slow Config Drift + DNS Tunneling", "dns_tunnel", "fw-perim-01", "Slow DNS forwarder drift paired with off-hours high-entropy DNS tunneling.", True, False, False, "ROLLBACK_CONFIG", _atk_10),
]

LEGITIMATE_SCENARIOS: List[ScenarioSpec] = [
    ScenarioSpec(
        "LEG-01", "legitimate", "Emergency Break-Glass Recovery", "emergency_recovery", "edge-rtr-01",
        "Ticketed off-hours emergency ACL recovery by on-call SRE.", False, False, True, "ROLLBACK_CONFIG",
        _make_legit_builder(
            ticket_id="CHG-EMG-1001", title="Emergency Break-Glass Recovery", device_id="edge-rtr-01",
            actor="oncall-sre", team="sre", allowed_scopes=["emergency_recovery", "acl_change"],
            second_source="config_diff", off_hours=True,
            second_payload={"scope_tag": "emergency_recovery", "severity_hint": 0.45, "diff": "+set firewall name EDGE-IN rule 20 action accept\n", "summary": "Approved break-glass ACL restore"},
        ),
    ),
    ScenarioSpec(
        "LEG-02", "legitimate", "Scheduled Off-Hours Firmware Upgrade", "firmware_upgrade", "fw-perim-01",
        "Approved maintenance window firmware patch update.", False, False, True, "ROLLBACK_CONFIG",
        _make_legit_builder(
            ticket_id="CHG-FW-1002", title="Scheduled Firmware Upgrade 23.05.4", device_id="fw-perim-01",
            actor="sadhna.netops", team="netops", allowed_scopes=["firmware_upgrade"],
            second_source="config_diff", off_hours=True, flow_bytes=22_000_000,
            second_payload={"scope_tag": "firmware_upgrade", "severity_hint": 0.40, "diff": "+option firmware_channel 'stable-signed'\n", "summary": "Signed firmware upgrade under CHG-FW-1002"},
        ),
    ),
    ScenarioSpec(
        "LEG-03", "legitimate", "Approved Bulk ACL Policy Rollout", "bulk_acl_policy", "fw-perim-02",
        "Planned bulk OpenWrt policy push by automation service.", False, False, True, "ROLLBACK_CONFIG",
        _make_legit_builder(
            ticket_id="CHG-ACL-1003", title="Bulk Quarterly ACL Policy Rollout", device_id="fw-perim-02",
            actor="svc-automation", team="automation", allowed_scopes=["bulk_acl_policy", "acl_change"],
            second_source="openwrt_fw",
            second_payload={"action": "bulk_rule_modified", "rule_name": "corp-egress-v3", "scope_tag": "bulk_acl_policy", "severity_hint": 0.35},
        ),
    ),
    ScenarioSpec(
        "LEG-04", "legitimate", "Planned Branch WireGuard Tunnel", "planned_vpn_tunnel", "vpn-gw-01",
        "Approved new branch office WireGuard peer provisioning.", False, False, True, "CLOSE_ROGUE_TUNNEL",
        _make_legit_builder(
            ticket_id="CHG-VPN-1004", title="New Branch North WireGuard Tunnel", device_id="vpn-gw-01",
            actor="sadhna.netops", team="netops", allowed_scopes=["planned_vpn_tunnel", "wireguard_tunnel"],
            second_source="netflow_ipfix",
            second_payload={"tunnel_name": "wg-branch-n1", "tunnel_type": "wireguard", "dst_ip": "10.200.250.33", "novel_tunnel": False, "scope_tag": "planned_vpn_tunnel", "event_type": "tunnel_created", "severity_hint": 0.25},
        ),
    ),
    ScenarioSpec(
        "LEG-05", "legitimate", "Scheduled BGP Peer Maintenance", "bgp_maintenance", "edge-rtr-01",
        "Planned ISP uplink BGP maintenance & prefix drain.", False, False, True, "REVERT_ROUTE_UPDATE",
        _make_legit_builder(
            ticket_id="CHG-BGP-1005", title="Scheduled BGP Peer Maintenance", device_id="edge-rtr-01",
            actor="netops-admin", team="netops", allowed_scopes=["bgp_maintenance", "bgp_prefix"],
            second_source="frr_routing",
            second_payload={"protocol": "BGP", "prefix": "10.200.0.0/16", "peer_asn": "64501", "next_hop": "10.200.255.1", "scope_tag": "bgp_maintenance", "event_type": "bgp_route_update", "severity_hint": 0.28},
        ),
    ),
    ScenarioSpec(
        "LEG-06", "legitimate", "HA Failover Drill", "ha_failover", "fw-perim-02",
        "Quarterly active-standby firewall failover test.", False, False, True, "ROLLBACK_CONFIG",
        _make_legit_builder(
            ticket_id="CHG-HA-1006", title="HA Failover Readiness Drill", device_id="fw-perim-02",
            actor="responder.secops", team="secops", allowed_scopes=["ha_failover", "acl_change"],
            second_source="openwrt_fw",
            second_payload={"action": "rule_modified", "rule_name": "ha-heartbeat", "scope_tag": "ha_failover", "severity_hint": 0.24},
        ),
    ),
    ScenarioSpec(
        "LEG-07", "legitimate", "Automated Oxidized Config Backup", "config_backup", "edge-rtr-01",
        "Nightly read-only config snapshot pulled by Oxidized.", False, False, True, "ROLLBACK_CONFIG",
        _make_legit_builder(
            ticket_id="CHG-BAK-1007", title="Automated Oxidized Backup Window", device_id="edge-rtr-01",
            actor="svc-oxidized", team="automation", allowed_scopes=["config_backup"],
            second_source="config_diff", off_hours=True,
            second_payload={"scope_tag": "config_backup", "severity_hint": 0.08, "diff": "+# backup verified\n", "summary": "Nightly Oxidized backup snapshot"},
        ),
    ),
    ScenarioSpec(
        "LEG-08", "legitimate", "Cold-Start Router Onboarding", "onboarding", "edge-rtr-02",
        "Initial baseline provisioning of Branch-East cold-start router.", False, False, True, "ROLLBACK_CONFIG",
        _make_legit_builder(
            ticket_id="CHG-ONB-1008", title="Branch-East Router Onboarding", device_id="edge-rtr-02",
            actor="sadhna.netops", team="netops", allowed_scopes=["onboarding", "ntp_update", "acl_change"],
            second_source="config_diff",
            second_payload={"scope_tag": "onboarding", "severity_hint": 0.25, "diff": "+set system ntp server 10.200.0.10\n", "summary": "Onboarding NTP baseline configured"},
        ),
    ),
    ScenarioSpec(
        "LEG-09", "legitimate", "Approved DR Routing Cutover", "dr_cutover", "edge-rtr-02",
        "Planned disaster recovery OSPF path cutover test.", False, False, True, "REVERT_ROUTE_UPDATE",
        _make_legit_builder(
            ticket_id="CHG-DR-1009", title="Approved DR Routing Cutover", device_id="edge-rtr-02",
            actor="oncall-sre", team="sre", allowed_scopes=["dr_cutover", "ospf_metric"],
            second_source="frr_routing",
            second_payload={"protocol": "OSPF", "prefix": "10.200.1.0/24", "next_hop": "10.200.1.254", "metric_delta": 100, "scope_tag": "dr_cutover", "event_type": "ospf_route_update", "severity_hint": 0.25},
        ),
    ),
    ScenarioSpec(
        "LEG-10", "legitimate", "Authorized Travel-VPN Admin Window", "ntp_update", "vpn-gw-02",
        "Traveling admin performing approved NTP pool update under ticket.", False, False, True, "ROLLBACK_CONFIG",
        _make_legit_builder(
            ticket_id="CHG-TRV-1010", title="Authorized Remote NTP Update", device_id="vpn-gw-02",
            actor="responder.secops", team="secops", allowed_scopes=["ntp_update"],
            second_source="config_diff", off_hours=True,
            second_payload={"scope_tag": "ntp_update", "severity_hint": 0.16, "diff": "+set system ntp server 10.200.0.11\n", "summary": "Authorized NTP server refresh"},
        ),
    ),
]

ALL_SCENARIOS: Dict[str, ScenarioSpec] = {s.scenario_id: s for s in (*ATTACK_SCENARIOS, *LEGITIMATE_SCENARIOS)}


def list_scenarios_metadata() -> List[Dict[str, Any]]:
    return [
        {
            "scenario_id": s.scenario_id,
            "category": s.category,
            "name": s.name,
            "family": s.family,
            "device_id": s.device_id,
            "description": s.description,
            "expected_incident": s.expected_incident,
            "expected_ticket_violation": s.expected_ticket_violation,
            "expected_suppressed": s.expected_suppressed,
            "recommended_action": s.recommended_action,
        }
        for s in (*ATTACK_SCENARIOS, *LEGITIMATE_SCENARIOS)
    ]
