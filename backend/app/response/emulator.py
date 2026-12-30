"""Sandboxed emulated edge fleet of 6 devices with canonical SHA-256 state hashing."""

from __future__ import annotations

import hashlib
import json
from typing import Any, Dict, List

from app.db.models import Device


def canonical_state_json(state: Dict[str, Any]) -> str:
    return json.dumps(state, sort_keys=True, separators=(",", ":"))


def canonical_state_hash(state: Dict[str, Any]) -> str:
    return hashlib.sha256(canonical_state_json(state).encode("utf-8")).hexdigest()


def get_device_state(device: Device) -> Dict[str, Any]:
    return json.loads(device.state_json)


def save_device_state(device: Device, state: Dict[str, Any]) -> str:
    canon = canonical_state_json(state)
    digest = hashlib.sha256(canon.encode("utf-8")).hexdigest()
    device.state_json = canon
    device.state_sha256 = digest
    return digest


def apply_config_mutation_from_diff(current_config: str, unified_diff: str) -> str:
    """Safely apply added lines from a simulated unified diff to the emulated running config."""
    lines = current_config.splitlines()
    added = [
        line[1:]
        for line in unified_diff.splitlines()
        if line.startswith("+") and not line.startswith("+++")
    ]
    for item in added:
        if item.strip() and item not in lines:
            lines.append(item)
    return "\n".join(lines) + "\n"


def build_initial_fleet() -> List[Dict[str, Any]]:
    """Return 6 pre-configured sandboxed edge devices (1 cold-start newly onboarded router)."""
    specs = [
        {
            "device_id": "edge-rtr-01",
            "hostname": "edge-rtr-01.edgesentinel.lab",
            "role": "border-router",
            "vendor": "VyOS 1.4 + FRRouting",
            "os_version": "VyOS 1.4.0-rolling",
            "mgmt_ip": "10.200.1.1",
            "site": "HQ-Core-Pop",
            "is_cold_start": False,
            "observation_count": 420,
            "baseline_config": (
                "set system host-name edge-rtr-01\n"
                "set system ntp server 10.200.0.10\n"
                "set service ssh port 22\n"
                "set service ssh disable-password-authentication\n"
                "set protocols bgp local-as 64512\n"
                "set protocols bgp neighbor 10.200.255.1 remote-as 64501\n"
                "set firewall name EDGE-IN default-action drop\n"
                "set firewall name EDGE-IN rule 10 action accept\n"
                "set firewall name EDGE-IN rule 10 protocol tcp\n"
                "set firewall name EDGE-IN rule 10 destination port 443\n"
            ),
            "tunnels": [],
            "routes": [
                {"prefix": "10.200.0.0/16", "protocol": "BGP", "next_hop": "10.200.255.1", "peer_asn": "64501", "baseline": True},
                {"prefix": "172.16.10.0/24", "protocol": "OSPF", "next_hop": "10.200.1.254", "peer_asn": "local", "baseline": True},
            ],
            "sessions": [
                {"session_id": "sess-ops-101", "actor": "sadhna.netops", "src_ip": "10.200.10.5", "method": "ssh-key", "suspicious": False}
            ],
        },
        {
            "device_id": "edge-rtr-02",
            "hostname": "edge-rtr-02.edgesentinel.lab",
            "role": "border-router",
            "vendor": "VyOS 1.4 + FRRouting",
            "os_version": "VyOS 1.4.0-rolling",
            "mgmt_ip": "10.200.1.2",
            "site": "Branch-East-NEW",
            "is_cold_start": True,
            "observation_count": 8,  # Cold-start newly onboarded device! alpha = 8/(8+50) = 13.8%
            "baseline_config": (
                "set system host-name edge-rtr-02\n"
                "set system ntp server 10.200.0.10\n"
                "set service ssh port 22\n"
                "set protocols bgp local-as 64512\n"
                "set protocols ospf area 0 network 10.200.1.0/24\n"
                "set firewall name EDGE-IN default-action drop\n"
            ),
            "tunnels": [],
            "routes": [
                {"prefix": "10.200.1.0/24", "protocol": "OSPF", "next_hop": "10.200.1.254", "peer_asn": "local", "baseline": True},
            ],
            "sessions": [],
        },
        {
            "device_id": "fw-perim-01",
            "hostname": "fw-perim-01.edgesentinel.lab",
            "role": "perimeter-firewall",
            "vendor": "OpenWrt 23.05 / nftables",
            "os_version": "OpenWrt 23.05.4",
            "mgmt_ip": "10.200.2.1",
            "site": "HQ-DMZ",
            "is_cold_start": False,
            "observation_count": 365,
            "baseline_config": (
                "config system\n"
                "  option hostname 'fw-perim-01'\n"
                "config rule 'allow-https-wan'\n"
                "  option src 'wan'\n"
                "  option dest 'lan'\n"
                "  option proto 'tcp'\n"
                "  option dest_port '443'\n"
                "  option target 'ACCEPT'\n"
                "config rule 'drop-mgmt-wan'\n"
                "  option src 'wan'\n"
                "  option dest_port '22'\n"
                "  option target 'DROP'\n"
            ),
            "tunnels": [],
            "routes": [
                {"prefix": "10.200.2.0/24", "protocol": "STATIC", "next_hop": "10.200.2.254", "peer_asn": "local", "baseline": True}
            ],
            "sessions": [
                {"session_id": "sess-fw-201", "actor": "responder.secops", "src_ip": "10.200.10.9", "method": "ssh-key", "suspicious": False}
            ],
        },
        {
            "device_id": "fw-perim-02",
            "hostname": "fw-perim-02.edgesentinel.lab",
            "role": "perimeter-firewall",
            "vendor": "OpenWrt 23.05 / nftables",
            "os_version": "OpenWrt 23.05.4",
            "mgmt_ip": "10.200.2.2",
            "site": "DR-DMZ",
            "is_cold_start": False,
            "observation_count": 210,
            "baseline_config": (
                "config system\n"
                "  option hostname 'fw-perim-02'\n"
                "config rule 'allow-https-dr'\n"
                "  option src 'wan'\n"
                "  option dest 'lan'\n"
                "  option dest_port '443'\n"
                "  option target 'ACCEPT'\n"
                "config rule 'drop-all-default'\n"
                "  option target 'DROP'\n"
            ),
            "tunnels": [],
            "routes": [
                {"prefix": "10.200.20.0/24", "protocol": "STATIC", "next_hop": "10.200.20.254", "peer_asn": "local", "baseline": True}
            ],
            "sessions": [],
        },
        {
            "device_id": "vpn-gw-01",
            "hostname": "vpn-gw-01.edgesentinel.lab",
            "role": "vpn-gateway",
            "vendor": "strongSwan + WireGuard",
            "os_version": "Linux 6.6 / wg-tools 1.0",
            "mgmt_ip": "10.200.3.1",
            "site": "HQ-RemoteAccess",
            "is_cold_start": False,
            "observation_count": 310,
            "baseline_config": (
                "[Interface]\n"
                "# wg-corp0 headquarters site tunnel\n"
                "Address = 10.250.0.1/24\n"
                "ListenPort = 51820\n"
                "[Peer]\n"
                "# Approved Branch West peer\n"
                "AllowedIPs = 10.250.1.0/24\n"
                "Endpoint = 10.200.250.10:51820\n"
            ),
            "tunnels": [
                {"name": "wg-corp0", "type": "wireguard", "peer": "10.200.250.10", "status": "up", "authorized": True}
            ],
            "routes": [
                {"prefix": "10.250.1.0/24", "protocol": "CONNECTED", "next_hop": "wg-corp0", "peer_asn": "local", "baseline": True}
            ],
            "sessions": [],
        },
        {
            "device_id": "vpn-gw-02",
            "hostname": "vpn-gw-02.edgesentinel.lab",
            "role": "vpn-gateway",
            "vendor": "strongSwan + WireGuard",
            "os_version": "Linux 6.6 / strongSwan 5.9",
            "mgmt_ip": "10.200.3.2",
            "site": "DR-RemoteAccess",
            "is_cold_start": False,
            "observation_count": 145,
            "baseline_config": (
                "conn corp-dr-ikev2\n"
                "  keyexchange=ikev2\n"
                "  left=10.200.3.2\n"
                "  right=10.200.250.20\n"
                "  auto=start\n"
            ),
            "tunnels": [
                {"name": "ipsec-dr0", "type": "ipsec", "peer": "10.200.250.20", "status": "up", "authorized": True}
            ],
            "routes": [
                {"prefix": "10.250.2.0/24", "protocol": "STATIC", "next_hop": "ipsec-dr0", "peer_asn": "local", "baseline": True}
            ],
            "sessions": [],
        },
    ]

    result = []
    for spec in specs:
        state = {
            "device_id": spec["device_id"],
            "hostname": spec["hostname"],
            "running_config": spec["baseline_config"],
            "tunnels": spec["tunnels"],
            "routes": spec["routes"],
            "sessions": spec["sessions"],
            "firmware_version": spec["os_version"],
        }
        canon = canonical_state_json(state)
        result.append(
            {
                **spec,
                "state_json": canon,
                "state_sha256": hashlib.sha256(canon.encode("utf-8")).hexdigest(),
            }
        )
    return result
