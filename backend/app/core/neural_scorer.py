"""Lightweight CPU-friendly neural chain scorer (PyTorch default + zero-bloat NumPy MLP mode).

Architecture: 12 -> 24 (SiLU) -> 12 (ReLU) -> 1 (Sigmoid), zero fixed attack signatures.
Set SCORER_BACKEND=numpy to run cleanly in low-RAM free tiers (~100 MB) without importing PyTorch.
"""

from __future__ import annotations

import math
import os
import threading
from typing import Iterable, List, Sequence

import numpy as np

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


def _resolve_backend_name() -> str:
    # Read env directly with Settings fallback so standalone tests/scripts respect SCORER_BACKEND cleanly.
    raw = os.environ.get("SCORER_BACKEND", "").strip().lower()
    if not raw:
        try:
            from app.config import get_settings

            raw = get_settings().scorer_backend
        except Exception:
            raw = "auto"

    if raw == "numpy":
        return "numpy"
    if raw == "torch":
        return "torch"
    try:
        import importlib.util

        return "torch" if importlib.util.find_spec("torch") is not None else "numpy"
    except Exception:
        return "numpy"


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


def _sigmoid(x: np.ndarray) -> np.ndarray:
    return 1.0 / (1.0 + np.exp(-np.clip(x, -30.0, 30.0)))


def _silu(x: np.ndarray) -> np.ndarray:
    s = _sigmoid(x)
    return x * s


def _silu_grad(x: np.ndarray) -> np.ndarray:
    s = _sigmoid(x)
    return s * (1.0 + x * (1.0 - s))


class _NumPyChainScoringNet:
    """Exact pure-NumPy 12->24(SiLU)->12(ReLU)->1(Sigmoid) MLP trained with Adam + BCE."""

    def __init__(self, in_dim: int = INPUT_DIM, seed: int = 17) -> None:
        rng = np.random.default_rng(seed)
        # Kaiming/Xavier-like uniform initialization matching compact PyTorch Linear defaults
        self.w1 = rng.uniform(-1.0 / math.sqrt(in_dim), 1.0 / math.sqrt(in_dim), (in_dim, 24)).astype(np.float32)
        self.b1 = np.zeros(24, dtype=np.float32)
        self.w2 = rng.uniform(-1.0 / math.sqrt(24), 1.0 / math.sqrt(24), (24, 12)).astype(np.float32)
        self.b2 = np.zeros(12, dtype=np.float32)
        self.w3 = rng.uniform(-1.0 / math.sqrt(12), 1.0 / math.sqrt(12), (12, 1)).astype(np.float32)
        self.b3 = np.zeros(1, dtype=np.float32)

    def _forward_cache(self, x: np.ndarray):
        z1 = x @ self.w1 + self.b1
        a1 = _silu(z1)
        z2 = a1 @ self.w2 + self.b2
        a2 = np.maximum(0.0, z2)
        z3 = a2 @ self.w3 + self.b3
        p = _sigmoid(z3)
        return z1, a1, z2, a2, p

    def forward(self, x: np.ndarray) -> np.ndarray:
        _, _, _, _, p = self._forward_cache(x.astype(np.float32))
        return p

    def fit(self, x: np.ndarray, y: np.ndarray, *, epochs: int = 90, lr: float = 0.025, weight_decay: float = 1e-3) -> None:
        xf = x.astype(np.float32)
        yt = y.astype(np.float32).reshape(-1, 1)
        n = float(xf.shape[0])
        beta1, beta2, eps = 0.9, 0.999, 1e-8

        params = [self.w1, self.b1, self.w2, self.b2, self.w3, self.b3]
        m = [np.zeros_like(p) for p in params]
        v = [np.zeros_like(p) for p in params]

        for step in range(1, epochs + 1):
            z1, a1, z2, a2, p = self._forward_cache(xf)
            # dL/dz3 for mean binary cross-entropy with sigmoid output
            dz3 = (p - yt) / n
            gw3 = a2.T @ dz3 + weight_decay * self.w3
            gb3 = np.sum(dz3, axis=0)

            da2 = dz3 @ self.w3.T
            dz2 = da2 * (z2 > 0.0).astype(np.float32)
            gw2 = a1.T @ dz2 + weight_decay * self.w2
            gb2 = np.sum(dz2, axis=0)

            da1 = dz2 @ self.w2.T
            dz1 = da1 * _silu_grad(z1)
            gw1 = xf.T @ dz1 + weight_decay * self.w1
            gb1 = np.sum(dz1, axis=0)

            grads = [gw1, gb1, gw2, gb2, gw3, gb3]
            bc1 = 1.0 - (beta1 ** step)
            bc2 = 1.0 - (beta2 ** step)
            for idx, (param, grad) in enumerate(zip(params, grads)):
                m[idx] = beta1 * m[idx] + (1.0 - beta1) * grad
                v[idx] = beta2 * v[idx] + (1.0 - beta2) * (grad * grad)
                m_hat = m[idx] / bc1
                v_hat = v[idx] / bc2
                param -= (lr * m_hat / (np.sqrt(v_hat) + eps)).astype(np.float32)


def _fit_torch_model(x_train: np.ndarray, y_train: np.ndarray, *, epochs: int, lr: float, seed: int):
    import torch
    import torch.nn as nn

    torch.manual_seed(seed)
    model = nn.Sequential(
        nn.Linear(x_train.shape[1], 24),
        nn.SiLU(),
        nn.Linear(24, 12),
        nn.ReLU(),
        nn.Linear(12, 1),
        nn.Sigmoid(),
    )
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


class NeuralChainScorer:
    """Thread-safe neural chain scorer supporting both PyTorch and lightweight NumPy backends."""

    def __init__(self, seed: int = 17, backend: str | None = None) -> None:
        self._lock = threading.Lock()
        self.seed = seed
        self.backend_name = (backend or _resolve_backend_name()).lower()
        x_prior, y_prior = _synthetic_prior_dataset(seed)
        self.model = self._build_and_fit(x_prior, y_prior, epochs=90, seed=seed)

    def _build_and_fit(
        self,
        x_train: np.ndarray,
        y_train: np.ndarray,
        *,
        epochs: int = 90,
        lr: float = 0.025,
        seed: int = 17,
    ):
        if self.backend_name == "torch":
            return _fit_torch_model(x_train, y_train, epochs=epochs, lr=lr, seed=seed)
        net = _NumPyChainScoringNet(in_dim=x_train.shape[1], seed=seed)
        net.fit(x_train, y_train, epochs=epochs, lr=lr, weight_decay=1e-3)
        return net

    def fit_custom(self, x_samples: Sequence[Sequence[float]], y_labels: Iterable[float], epochs: int = 120) -> None:
        x_arr = np.asarray(x_samples, dtype=np.float32)
        y_arr = np.asarray(list(y_labels), dtype=np.float32)
        if x_arr.ndim != 2 or x_arr.shape[0] < 4:
            raise ValueError("Need at least 4 training samples to fit NeuralChainScorer")
        with self._lock:
            self.model = self._build_and_fit(x_arr, y_arr, epochs=epochs, seed=self.seed)

    def predict_proba(self, features: Sequence[float]) -> float:
        arr = np.asarray(features, dtype=np.float32).reshape(1, -1)
        if self.backend_name == "torch":
            import torch

            with self._lock, torch.no_grad():
                prob = float(self.model(torch.from_numpy(arr)).item())
        else:
            with self._lock:
                prob = float(self.model.forward(arr).item())
        if math.isnan(prob):
            return 0.0
        return round(max(0.0, min(1.0, prob)), 4)

    def predict_batch(self, x_batch: Sequence[Sequence[float]]) -> List[float]:
        arr = np.asarray(x_batch, dtype=np.float32)
        if self.backend_name == "torch":
            import torch

            with self._lock, torch.no_grad():
                probs = self.model(torch.from_numpy(arr)).squeeze(-1).tolist()
        else:
            with self._lock:
                probs = self.model.forward(arr).squeeze(-1).tolist()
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
