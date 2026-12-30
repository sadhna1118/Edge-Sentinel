"""Tests for chain detection, scenario studio verdicts, containment, and 1-step undo SHA-256 proof."""

from __future__ import annotations

from tests.conftest import csrf_headers, login_as


def test_atk03_correlates_and_undo_restores_exact_sha256(client, test_env_vars):
    sess = login_as(client, "sadhna", test_env_vars["DEMO_ADMIN_PASSWORD"])
    hdr = csrf_headers(sess["csrf"])

    # Trigger ATK-03 (Rogue WireGuard tunnel + covert egress)
    run_resp = client.post("/api/v1/scenarios/ATK-03/run", headers=hdr)
    assert run_resp.status_code == 200, run_resp.text
    run_data = run_resp.json()
    assert run_data["verdict"] == "DETECTED_CORRELATED_INCIDENT"
    assert run_data["incidents_created"] == 1
    inc = run_data["incident"]
    assert inc is not None
    assert inc["confidence_score"] >= 60.0
    assert inc["graph"]["node_count"] >= 3
    assert "wg-rogue0" in inc["config_diff"]

    # Execute recommended reversible containment
    exec_resp = client.post(
        "/api/v1/response/execute",
        json={
            "incident_id": inc["incident_id"],
            "action_type": inc["recommended_action"],
            "params": inc["recommended_action_params"],
        },
        headers=hdr,
    )
    assert exec_resp.status_code == 200, exec_resp.text
    act = exec_resp.json()
    assert act["status"] == "executed"
    assert act["pre_action_sha256"] != act["post_action_sha256"]

    # Execute One-Step Undo and verify exact cryptographic SHA-256 match
    undo_resp = client.post(f"/api/v1/response/{act['action_id']}/undo", headers=hdr)
    assert undo_resp.status_code == 200, undo_resp.text
    undone = undo_resp.json()
    assert undone["status"] == "undone"
    assert undone["sha256_verified"] is True
    assert undone["restored_sha256"] == act["pre_action_sha256"]
    assert undone["restore_diff"]


def test_leg01_suppressed_and_atk06_escalates_ticket_violation(client, test_env_vars):
    sess = login_as(client, "responder", test_env_vars["DEMO_RESPONDER_PASSWORD"])
    hdr = csrf_headers(sess["csrf"])

    leg_resp = client.post("/api/v1/scenarios/LEG-01/run", headers=hdr)
    assert leg_resp.status_code == 200, leg_resp.text
    leg = leg_resp.json()
    assert leg["verdict"] == "SUPPRESSED_CLEANLY"
    assert leg["incidents_created"] == 0
    assert leg["suppressed_count"] >= 2

    atk6_resp = client.post("/api/v1/scenarios/ATK-06/run", headers=hdr)
    assert atk6_resp.status_code == 200, atk6_resp.text
    atk6 = atk6_resp.json()
    assert atk6["verdict"] == "ESCALATED_TICKET_VIOLATION"
    assert atk6["scope_violations"] >= 1
    assert atk6["incident"]["ticket_violation"] is True
    assert atk6["incident"]["confidence_score"] >= 75.0
