"""Tests for dual neural scorer backends: PyTorch default and zero-bloat NumPy MLP."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import numpy as np

from app.core.neural_scorer import NeuralChainScorer, _NumPyChainScoringNet, _silu_grad, _synthetic_prior_dataset

BACKEND_ROOT = Path(__file__).resolve().parent.parent


def test_numpy_mlp_matches_torch_prior_predictions():
    x_data, y_data = _synthetic_prior_dataset(seed=17)
    np_scorer = NeuralChainScorer(seed=17, backend="numpy")
    pt_scorer = NeuralChainScorer(seed=17, backend="torch")

    assert np_scorer.backend_name == "numpy"
    assert pt_scorer.backend_name == "torch"

    np_preds = np.asarray(np_scorer.predict_batch(x_data))
    pt_preds = np.asarray(pt_scorer.predict_batch(x_data))
    np_acc = float(np.mean((np_preds >= 0.5) == (y_data >= 0.5)))
    pt_acc = float(np.mean((pt_preds >= 0.5) == (y_data >= 0.5)))

    assert np_acc >= 0.95, f"NumPy accuracy too low: {np_acc}"
    assert pt_acc >= 0.95, f"PyTorch accuracy too low: {pt_acc}"


def test_numpy_mlp_analytical_gradient_check():
    rng = np.random.default_rng(7)
    x = rng.normal(0.0, 1.0, (6, 12)).astype(np.float32)
    y = np.array([[1.0], [0.0], [1.0], [0.0], [1.0], [0.0]], dtype=np.float32)
    net = _NumPyChainScoringNet(in_dim=12, seed=7)

    # Analytical gradient for w3[0, 0]
    z1, a1, z2, a2, p = net._forward_cache(x)
    dz3 = (p - y) / float(x.shape[0])
    grad_w3_00 = float((a2.T @ dz3)[0, 0])

    # Finite-difference numerical gradient
    eps = 1e-4
    net.w3[0, 0] += eps
    p_plus = np.clip(net.forward(x), 1e-6, 1.0 - 1e-6)
    loss_plus = float(-np.mean(y * np.log(p_plus) + (1.0 - y) * np.log(1.0 - p_plus)))

    net.w3[0, 0] -= 2.0 * eps
    p_minus = np.clip(net.forward(x), 1e-6, 1.0 - 1e-6)
    loss_minus = float(-np.mean(y * np.log(p_minus) + (1.0 - y) * np.log(1.0 - p_minus)))
    net.w3[0, 0] += eps

    num_grad = (loss_plus - loss_minus) / (2.0 * eps)
    assert abs(grad_w3_00 - num_grad) < 1e-3, f"grad mismatch: {grad_w3_00} vs {num_grad}"
    assert np.all(np.isfinite(_silu_grad(np.array([-20.0, 0.0, 20.0]))))


def test_numpy_backend_never_imports_torch():
    env = os.environ.copy()
    env["SCORER_BACKEND"] = "numpy"
    code = (
        f"import sys; sys.path.insert(0, {str(BACKEND_ROOT)!r}); "
        "from app.core.neural_scorer import get_default_neural_scorer; "
        "s = get_default_neural_scorer(); "
        "assert s.backend_name == 'numpy'; "
        "assert 'torch' not in sys.modules, 'torch must not be imported in numpy mode!'; "
        "p = s.predict_proba([1,1,0.9,0.95,1,1,0,1,0.9,0.9,0.8,0.9]); "
        "assert p > 0.7, p; "
        "print('TORCH_FREE_OK', p)"
    )
    res = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True, timeout=30)
    assert res.returncode == 0, res.stderr + res.stdout
    assert "TORCH_FREE_OK" in res.stdout


def test_lofo_under_numpy_backend(monkeypatch):
    monkeypatch.setenv("SCORER_BACKEND", "numpy")
    from app.validation.lofo_evaluator import run_lofo_evaluation

    results = run_lofo_evaluation(trials_per_scenario=3, seed=42)
    es = results["summary"]["edgesentinel"]
    sur = results["summary"]["suricata"]
    iso = results["summary"]["isolation_forest"]
    assert es["f1_score"] > sur["f1_score"]
    assert es["f1_score"] > iso["f1_score"]
    assert es["recall"] >= 85.0
