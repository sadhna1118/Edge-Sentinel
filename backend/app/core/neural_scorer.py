"""Lightweight CPU-friendly PyTorch neural chain scorer (zero fixed attack signatures)."""

from __future__ import annotations

import math
import threading
from typing import Iterable, List, Sequence

import numpy as np
import torch
import torch.nn as nn

FEATURE_NAMES: tuple[str, ...] = (
    "plane_diversity_norm",
    "event_density_norm",
    "mean_anomaly",
    "max_anomaly",
    "unticketed_sensitive_ratio",
    "ticket_violation_flag",
    "suppressed_ratio",
    "novel_tunnel_or_route_flag",
    "egress_exfil_score",
    "config_risk_score",
    "auth_novelty_score",
    "temporal_span_tightness",
)
INPUT_DIM = len(FEATURE_NAMES)


class ChainScoringNet(nn.Module):
    """Compact MLP trained solely on structural multi-plane behavioral chain features."""

    def __init__(self, in_dim: int = INPUT_DIM) -> None:
        super().__init__()
        self.net = nn.Sequential(
            nn.Linear(in_dim, 24),
            nn.SiLU(),
            nn.Linear(24, 12),
            nn.ReLU(),
            nn.Linear(12, 1),
            nn.Sigmoid(),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.net(x)


def _synthetic_prior_dataset(seed: int = 17) -> tuple[np.ndarray, np.ndarray]:
    """Generate physics-inspired structural prior samples (no vendor or attack signatures)."""
    rng = np.random.default_rng(seed)
    xs: List[List[float]] = []
    ys: List[float] = []

    # Multi-plane un-ticketed chains (malicious structural archetype)
    for _ in range(180):
        plane_div = float(rng.uniform(0.50, 1.0))
        density = float(rng.uniform(0.35, 1.0))
        mean_a = float(rng.uniform(0.45, 0.92))
        max_a = float(rng.uniform(max(mean_a, 0.62), 1.0))
        untick = float(rng.uniform(0.40, 1.0))
        viol = float(rng.choice([0.0, 1.0], p=[0.65, 0.35]))
        supp = float(rng.uniform(0.0, 0.25))
        novel = float(rng.choice([0.0, 1.0], p=[0.25, 0.75]))
        egress = float(rng.uniform(0.25, 1.0))
        cfg = float(rng.uniform(0.30, 1.0))
        auth_n = float(rng.uniform(0.20, 0.95))
        tight = float(rng.uniform(0.50, 1.0))
        xs.append([plane_div, density, mean_a, max_a, untick, viol, supp, novel, egress, cfg, auth_n, tight])
        ys.append(1.0)

    # Ticket-explained admin work & isolated weak signals (benign structural archetype)
    for _ in range(180):
        plane_div = float(rng.uniform(0.25, 0.75))
        density = float(rng.uniform(0.125, 0.65))
        mean_a = float(rng.uniform(0.02, 0.32))
        max_a = float(rng.uniform(mean_a, 0.48))
        untick = float(rng.uniform(0.0, 0.25))
        viol = 0.0
        supp = float(rng.uniform(0.50, 1.0))
        novel = float(rng.choice([0.0, 1.0], p=[0.85, 0.15]))
        egress = float(rng.uniform(0.0, 0.25))
        cfg = float(rng.uniform(0.0, 0.38))
        auth_n = float(rng.uniform(0.0, 0.30))
        tight = float(rng.uniform(0.15, 0.75))
        xs.append([plane_div, density, mean_a, max_a, untick, viol, supp, novel, egress, cfg, auth_n, tight])
        ys.append(0.0)

    # Single isolated weak signal (NOT a chain -> benign noise)
    for _ in range(60):
        xs.append([
            0.25,
            0.125,
            float(rng.uniform(0.30, 0.55)),
            float(rng.uniform(0.35, 0.60)),
            float(rng.uniform(0.0, 0.5)),
            0.0,
            0.0,
            0.0,
            float(rng.uniform(0.0, 0.2)),
            float(rng.uniform(0.0, 0.2)),
            float(rng.uniform(0.1, 0.5)),
            1.0,
        ])
        ys.append(0.0)

    return np.asarray(xs, dtype=np.float32), np.asarray(ys, dtype=np.float32)


class NeuralChainScorer:
    """Thread-safe wrapper around ChainScoringNet supporting fresh LOFO training."""

    def __init__(self, seed: int = 17) -> None:
        self._lock = threading.Lock()
        self.seed = seed
        self.model = self._build_and_fit(*_synthetic_prior_dataset(seed), epochs=90, seed=seed)

    @staticmethod
    def _build_and_fit(
        x_train: np.ndarray,
        y_train: np.ndarray,
        *,
        epochs: int = 90,
        lr: float = 0.025,
        seed: int = 17,
    ) -> ChainScoringNet:
        torch.manual_seed(seed)
        model = ChainScoringNet(in_dim=x_train.shape[1])
        optimizer = torch.optim.Adam(model.parameters(), lr=lr, weight_decay=1e-3)
        loss_fn = nn.BCELoss()
        xt = torch.from_numpy(x_train.astype(np.float32))
        yt = torch.from_numpy(y_train.astype(np.float32)).unsqueeze(1)
        model.train()
        for _ in range(epochs):
            optimizer.zero_grad()
            preds = model(xt)
            loss = loss_fn(preds, yt)
            loss.backward()
            optimizer.step()
        model.eval()
        return model

    def fit_custom(self, x_samples: Sequence[Sequence[float]], y_labels: Iterable[float], epochs: int = 120) -> None:
        x_arr = np.asarray(x_samples, dtype=np.float32)
        y_arr = np.asarray(list(y_labels), dtype=np.float32)
        if x_arr.ndim != 2 or x_arr.shape[0] < 4:
            raise ValueError("Need at least 4 training samples to fit NeuralChainScorer")
        with self._lock:
            self.model = self._build_and_fit(x_arr, y_arr, epochs=epochs, seed=self.seed)

    def predict_proba(self, features: Sequence[float]) -> float:
        arr = np.asarray(features, dtype=np.float32).reshape(1, -1)
        with self._lock, torch.no_grad():
            prob = float(self.model(torch.from_numpy(arr)).item())
        if math.isnan(prob):
            return 0.0
        return round(max(0.0, min(1.0, prob)), 4)

    def predict_batch(self, x_batch: Sequence[Sequence[float]]) -> List[float]:
        arr = np.asarray(x_batch, dtype=np.float32)
        with self._lock, torch.no_grad():
            probs = self.model(torch.from_numpy(arr)).squeeze(-1).tolist()
        if isinstance(probs, float):
            probs = [probs]
        return [round(max(0.0, min(1.0, float(p))), 4) for p in probs]


_default_scorer: NeuralChainScorer | None = None
_scorer_lock = threading.Lock()


def get_default_neural_scorer() -> NeuralChainScorer:
    global _default_scorer
    with _scorer_lock:
        if _default_scorer is None:
            _default_scorer = NeuralChainScorer(seed=17)
        return _default_scorer
