"""Comparison baselines for LOFO benchmarking: Suricata-style signatures & IsolationForest."""

from __future__ import annotations

from typing import Dict, List, Set, Tuple

import numpy as np
from sklearn.ensemble import IsolationForest

# Mapping of known family signatures (ONLY available if that family was seen in training!)
_FAMILY_SIGNATURES: Dict[str, Tuple[str, ...]] = {
    "credential_acl": ("reused credential", "rule-999-temp", "8443"),
    "backdoor_config": ("maint_backdoor", "backdoor"),
    "rogue_tunnel": ("wg-rogue0", "51999"),
    "bgp_hijack": ("65509", "bgp_prefix_hijack"),
    "data_exfiltration": ("rule-999-egress", "4444"),
    "ticket_piggyback": ("wg-stealth", "stealth-key"),
    "firmware_c2": ("unsigned-custom", "c2_beacon"),
    "lateral_pivot": ("lateral_admin_hop", "pivot-key"),
    "ospf_poison": ("ospf_metric_poisoning", "-950"),
    "dns_tunnel": ("dns_forward_external", "dns_tunneling"),
}

# Generic noisy Suricata-like heuristics that fire on unusual legitimate admin work too
_GENERIC_ADMIN_FP_TOKENS: Tuple[str, ...] = (
    "emergency",
    "firmware",
    "bulk",
    "wireguard",
    "bgp",
    "off_hours",
    "failover",
)


class SuricataSignatureBaseline:
    """Signature-only baseline: matches tokens learned strictly from training families."""

    def __init__(self) -> None:
        self.known_tokens: Set[str] = set()

    def fit(self, training_families: Set[str]) -> None:
        self.known_tokens = set()
        for fam in training_families:
            for tok in _FAMILY_SIGNATURES.get(fam, ()):
                self.known_tokens.add(tok.lower())

    def score_events(self, events: List[Dict]) -> float:
        text_blob = " ".join(
            f"{e.get('event_type', '')} {e.get('summary', '')} {e.get('raw_excerpt', '')}"
            for e in events
        ).lower()
        # Check exact known signatures learned from seen training families
        for tok in self.known_tokens:
            if tok in text_blob:
                return 0.92
        # Generic off-hours/admin signature noise causes false positives & limited zero-day overlap
        generic_hits = sum(1 for tok in _GENERIC_ADMIN_FP_TOKENS if tok in text_blob)
        if generic_hits >= 2:
            return 0.62
        if "off_hours" in text_blob or any(e.get("attributes", {}).get("off_hours") for e in events):
            return 0.56
        return 0.14


class IsolationForestBaseline:
    """Public uncorrelated single-event IsolationForest baseline (no graph linking, no ticket awareness)."""

    def __init__(self, seed: int = 42) -> None:
        self.seed = seed
        self.model = IsolationForest(n_estimators=80, contamination=0.28, random_state=seed)

    @staticmethod
    def _event_vector(event: Dict) -> List[float]:
        attrs = event.get("attributes", {})
        plane_map = {"auth": 0.2, "config": 0.5, "tunnel": 0.8, "routing": 0.85, "flow": 0.4, "ticket": 0.0}
        return [
            plane_map.get(event.get("plane", ""), 0.1),
            float(event.get("severity_hint", 0.0)),
            float(event.get("baseline_deviation", event.get("severity_hint", 0.0))),
            min(1.0, float(attrs.get("bytes_out", 0.0)) / 150_000_000.0),
            1.0 if attrs.get("is_sensitive") else 0.0,
            1.0 if attrs.get("off_hours") else 0.0,
            1.0 if attrs.get("novel_tunnel") or attrs.get("origin_changed") else 0.0,
        ]

    def fit(self, training_event_lists: List[List[Dict]]) -> None:
        rows = [
            self._event_vector(ev)
            for ev_list in training_event_lists
            for ev in ev_list
            if ev.get("plane") != "ticket"
        ]
        if len(rows) < 6:
            rows = rows + [[0.2, 0.1, 0.1, 0.05, 0.0, 0.0, 0.0]] * 6
        self.model.fit(np.asarray(rows, dtype=np.float32))

    def score_events(self, events: List[Dict]) -> float:
        non_ticket = [ev for ev in events if ev.get("plane") != "ticket"]
        if not non_ticket:
            return 0.0
        vecs = np.asarray([self._event_vector(ev) for ev in non_ticket], dtype=np.float32)
        # Convert decision_function (lower = more anomalous) into [0, 1] risk score
        raw_scores = -self.model.decision_function(vecs)
        max_score = float(np.max(raw_scores))
        prob = 1.0 / (1.0 + np.exp(-8.0 * (max_score + 0.02)))
        return round(float(max(0.0, min(1.0, prob))), 4)
