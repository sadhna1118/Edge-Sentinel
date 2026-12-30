"""Tests for LOFO benchmark evaluator, metrics export, and public dataset replay adapters."""

from __future__ import annotations

from app.validation.lofo_evaluator import export_lofo_csv, run_lofo_evaluation
from tests.conftest import csrf_headers, login_as


def test_lofo_evaluator_outperforms_baselines():
    results = run_lofo_evaluation(trials_per_scenario=3, seed=42)
    assert results["folds"] == 10
    assert len(results["per_family"]) == 10

    s = results["summary"]
    es = s["edgesentinel"]
    sur = s["suricata"]
    iso = s["isolation_forest"]

    assert es["f1_score"] > sur["f1_score"]
    assert es["f1_score"] > iso["f1_score"]
    assert es["recall"] >= 80.0
    assert es["fpr"] <= 15.0
    assert 0.0 <= es["roc_auc"] <= 1.0

    csv_text = export_lofo_csv(results)
    assert "MACRO" in csv_text
    assert "ATK-03" in csv_text


def test_lofo_api_and_dataset_replay(client, test_env_vars):
    sess = login_as(client, "analyst", test_env_vars["DEMO_ANALYST_PASSWORD"])
    hdr = csrf_headers(sess["csrf"])

    lofo_resp = client.post("/api/v1/lofo/run", json={"trials_per_scenario": 2, "seed": 7}, headers=hdr)
    assert lofo_resp.status_code == 200, lofo_resp.text
    assert lofo_resp.json()["folds"] == 10

    csv_resp = client.get("/api/v1/lofo/export?format=csv")
    assert csv_resp.status_code == 200
    assert "edgesentinel" in csv_resp.headers["content-disposition"]

    for ds_id in ("LANL", "RIPE-RIS", "NFv2", "UNSW-NB15", "CIC-IDS2017", "CSE-CIC-IDS2018"):
        rep = client.post("/api/v1/datasets/replay", json={"dataset_id": ds_id}, headers=hdr)
        assert rep.status_code == 200, rep.text
        assert rep.json()["events_ingested"] >= 2
