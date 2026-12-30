"""Comprehensive security test suite: 401/403/429/413/CSRF/SQLi/XSS/HMAC/audit-tamper/static scan."""

from __future__ import annotations

import ast
import hashlib
import hmac
import json
import os
import re
import time
from pathlib import Path

import pytest
from starlette.websockets import WebSocketDisconnect

from app.db.database import SessionLocal
from app.db.models import AuditLog
from app.security.hmac_verify import compute_collector_signature
from app.security.rate_limit import rate_limiter
from tests.conftest import csrf_headers, login_as

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent


def test_unauthenticated_access_returns_401(client):
    client.cookies.clear()
    for path in ("/api/v1/fleet", "/api/v1/incidents", "/api/v1/audit", "/api/v1/registry/parsers"):
        r = client.get(path)
        assert r.status_code == 401, f"{path} returned {r.status_code}"

    with pytest.raises((WebSocketDisconnect, Exception)):
        with client.websocket_connect("/ws/telemetry"):
            pass


def test_security_headers_present(client):
    root = client.get("/")
    assert root.status_code == 200
    assert root.json() == {"service": "EdgeSentinel API", "status": "ok"}

    r = client.get("/api/v1/health")
    assert r.status_code == 200
    assert r.headers.get("X-Frame-Options") == "DENY"
    assert r.headers.get("X-Content-Type-Options") == "nosniff"
    assert "default-src 'self'" in r.headers.get("Content-Security-Policy", "")
    assert r.headers.get("Referrer-Policy") == "strict-origin-when-cross-origin"
    assert r.headers.get("Cross-Origin-Opener-Policy") == "same-origin"
    assert r.headers.get("Cross-Origin-Resource-Policy") == "same-origin"


def test_cors_origin_list_strips_trailing_slashes():
    from app.config import Settings

    s = Settings(cors_origins="https://app.example.com/, http://127.0.0.1:3000/ ")
    assert s.cors_origin_list == ["https://app.example.com", "http://127.0.0.1:3000"]


def test_csrf_enforced_on_cookie_mutations(client, test_env_vars):
    sess = login_as(client, "sadhna", test_env_vars["DEMO_ADMIN_PASSWORD"])
    # Missing header -> 403
    r_missing = client.post("/api/v1/scenarios/LEG-01/run")
    assert r_missing.status_code == 403
    # Wrong header -> 403
    r_bad = client.post("/api/v1/scenarios/LEG-01/run", headers={"X-CSRF-Token": "invalid.token"})
    assert r_bad.status_code == 403
    # Valid header -> 200
    r_ok = client.post("/api/v1/scenarios/LEG-01/run", headers=csrf_headers(sess["csrf"]))
    assert r_ok.status_code == 200


def test_rbac_enforcement(client, test_env_vars):
    # AUDITOR cannot trigger scenarios, LOFO, or containment
    aud = login_as(client, "auditor", test_env_vars["DEMO_AUDITOR_PASSWORD"])
    assert client.get("/api/v1/audit/verify").status_code == 200
    assert client.post("/api/v1/scenarios/ATK-01/run", headers=csrf_headers(aud["csrf"])).status_code == 403
    assert client.post("/api/v1/lofo/run", json={"trials_per_scenario": 2}, headers=csrf_headers(aud["csrf"])).status_code == 403
    assert client.post(
        "/api/v1/response/execute",
        json={"incident_id": "INC-FAKE1234", "action_type": "ROLLBACK_CONFIG"},
        headers=csrf_headers(aud["csrf"]),
    ).status_code == 403

    # ANALYST can run scenarios/LOFO, but CANNOT execute containment or create tickets
    anl = login_as(client, "analyst", test_env_vars["DEMO_ANALYST_PASSWORD"])
    assert client.post("/api/v1/scenarios/ATK-01/run", headers=csrf_headers(anl["csrf"])).status_code == 200
    assert client.post(
        "/api/v1/response/execute",
        json={"incident_id": "INC-FAKE1234", "action_type": "ROLLBACK_CONFIG"},
        headers=csrf_headers(anl["csrf"]),
    ).status_code == 403


def test_sqli_and_xss_payload_safety(client, test_env_vars):
    sess = login_as(client, "sadhna", test_env_vars["DEMO_ADMIN_PASSWORD"])
    r_sqli = client.get("/api/v1/telemetry?device_id=edge-rtr-01' OR '1'='1")
    assert r_sqli.status_code == 200
    assert r_sqli.json()["count"] == 0

    r_login_sqli = client.post("/api/v1/auth/login", json={"username": "admin' OR 1=1--", "password": "wrong"})
    assert r_login_sqli.status_code in {401, 422}

    # XSS attempt in ticket title MUST be rejected by strict Pydantic validator (422)
    r_ticket = client.post(
        "/api/v1/tickets",
        json={
            "ticket_id": "CHG-XSS-9001",
            "title": "<script>alert(1)</script> maintenance",
            "device_id": "edge-rtr-01",
            "actor_id": "sadhna.netops",
            "allowed_scopes": ["ntp_update"],
            "window_start": "2026-12-30T10:00:00Z",
            "window_end": "2026-12-30T14:00:00Z",
        },
        headers=csrf_headers(sess["csrf"]),
    )
    assert r_ticket.status_code == 422, r_ticket.text


def test_payload_size_limit_returns_413(client):
    huge = "x" * (600 * 1024)
    r = client.post(
        "/api/v1/collector/ingest",
        content=huge,
        headers={"Content-Type": "application/json", "Content-Length": str(len(huge))},
    )
    assert r.status_code == 413


def test_hmac_collector_ingestion(client, test_env_vars):
    body_obj = {
        "source_type": "vyos_syslog",
        "device_hint": "edge-rtr-01",
        "payload": {
            "timestamp": "2026-12-30T12:00:00Z",
            "device_id": "edge-rtr-01",
            "actor": "sadhna.netops",
            "event_type": "admin_login_success",
            "src_ip": "10.200.10.5",
        },
    }
    raw_bytes = json.dumps(body_obj).encode("utf-8")
    now_ts = str(int(time.time()))

    # Missing signature -> 401
    assert client.post("/api/v1/collector/ingest", content=raw_bytes, headers={"Content-Type": "application/json"}).status_code == 401

    # Invalid signature -> 401
    assert client.post(
        "/api/v1/collector/ingest",
        content=raw_bytes,
        headers={
            "Content-Type": "application/json",
            "X-Collector-Timestamp": now_ts,
            "X-Collector-Signature": "0" * 64,
        },
    ).status_code == 401

    # Stale timestamp (replay attack) -> 401
    stale_ts = str(int(time.time()) - 900)
    stale_sig = compute_collector_signature(stale_ts, raw_bytes, test_env_vars["COLLECTOR_HMAC_SECRET"])
    assert client.post(
        "/api/v1/collector/ingest",
        content=raw_bytes,
        headers={
            "Content-Type": "application/json",
            "X-Collector-Timestamp": stale_ts,
            "X-Collector-Signature": stale_sig,
        },
    ).status_code == 401

    # Valid HMAC -> 200
    good_sig = compute_collector_signature(now_ts, raw_bytes, test_env_vars["COLLECTOR_HMAC_SECRET"])
    ok = client.post(
        "/api/v1/collector/ingest",
        content=raw_bytes,
        headers={
            "Content-Type": "application/json",
            "X-Collector-Timestamp": now_ts,
            "X-Collector-Signature": good_sig,
        },
    )
    assert ok.status_code == 200, ok.text

    # Exact replay inside skew window MUST be rejected -> 401
    replay = client.post(
        "/api/v1/collector/ingest",
        content=raw_bytes,
        headers={
            "Content-Type": "application/json",
            "X-Collector-Timestamp": now_ts,
            "X-Collector-Signature": good_sig,
        },
    )
    assert replay.status_code == 401, replay.text


def test_cross_origin_csrf_and_cswsh_rejected(client, test_env_vars):
    sess = login_as(client, "sadhna", test_env_vars["DEMO_ADMIN_PASSWORD"])
    bad_origin = client.post(
        "/api/v1/scenarios/LEG-01/run",
        headers={**csrf_headers(sess["csrf"]), "Origin": "https://evil.example"},
    )
    assert bad_origin.status_code == 403

    with pytest.raises((WebSocketDisconnect, Exception)):
        with client.websocket_connect("/ws/telemetry", headers={"origin": "https://evil.example"}):
            pass


def test_logout_revokes_token_and_csv_ssrf_hardening(client, test_env_vars):
    from app.db.storage_adapters import _sanitize_endpoint_url
    from app.validation.lofo_evaluator import _safe_csv_cell

    sess = login_as(client, "analyst", test_env_vars["DEMO_ANALYST_PASSWORD"])
    saved_cookie = client.cookies.get("es_access_token")
    assert saved_cookie
    out = client.post("/api/v1/auth/logout", headers=csrf_headers(sess["csrf"]))
    assert out.status_code == 200

    # Reusing revoked JWT must return 401
    reused = client.get("/api/v1/fleet", headers={"Authorization": f"Bearer {saved_cookie}"})
    assert reused.status_code == 401

    # CSV formula injection neutralization
    assert _safe_csv_cell("=HYPERLINK('http://evil')") == "'=HYPERLINK('http://evil')"
    assert _safe_csv_cell("+1+1") == "'+1+1"
    assert _safe_csv_cell("normal") == "normal"

    # SSRF non-http scheme rejection
    with pytest.raises(ValueError):
        _sanitize_endpoint_url("file:///etc/passwd")
    assert _sanitize_endpoint_url("http://127.0.0.1:9200/") == "http://127.0.0.1:9200"


def test_rate_limiting_returns_429(client):
    rate_limiter.reset()
    client.app.state.login_rate_limit = 3
    try:
        statuses = [
            client.post("/api/v1/auth/login", json={"username": "nobody", "password": "bad"}).status_code
            for _ in range(5)
        ]
        assert 429 in statuses
    finally:
        client.app.state.login_rate_limit = 200
        rate_limiter.reset()


def test_audit_chain_tamper_detection(client, test_env_vars):
    login_as(client, "auditor", test_env_vars["DEMO_AUDITOR_PASSWORD"])
    clean_verify = client.get("/api/v1/audit/verify").json()
    assert clean_verify["valid"] is True

    # Simulate direct DB tampering on latest audit entry
    with SessionLocal() as db:
        row = db.query(AuditLog).order_by(AuditLog.id.desc()).first()
        assert row is not None
        original_outcome = row.outcome
        tampered_id = row.id
        row.outcome = "tampered-forged"
        db.commit()

    try:
        bad_verify = client.get("/api/v1/audit/verify").json()
        assert bad_verify["valid"] is False
        assert bad_verify["broken_at_id"] == tampered_id
    finally:
        # Restore intact chain so remaining tests/sessions stay clean
        with SessionLocal() as db:
            row = db.get(AuditLog, tampered_id)
            row.outcome = original_outcome
            db.commit()


def test_static_security_scan_zero_dangerous_calls():
    backend_app = PROJECT_ROOT / "backend" / "app"
    banned_call_names = {"ev" + "al", "ex" + "ec", "comp" + "ile"}
    banned_attr_pairs = {
        ("pic" + "kle", "lo" + "ads"),
        ("pic" + "kle", "lo" + "ad"),
        ("ya" + "ml", "lo" + "ad"),
        ("o" + "s", "sys" + "tem"),
    }

    for py_file in backend_app.rglob("*.py"):
        src = py_file.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    assert node.func.id not in banned_call_names, f"Dangerous call {node.func.id} in {py_file}"
                if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                    pair = (node.func.value.id, node.func.attr)
                    assert pair not in banned_attr_pairs, f"Dangerous call {pair} in {py_file}"
                    if node.func.value.id == "sub" + "process":
                        for kw in node.keywords:
                            if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                                raise AssertionError(f"shell=True subprocess in {py_file}")

    frontend_src = PROJECT_ROOT / "frontend" / "src"
    if frontend_src.exists():
        banned_fe = "dangerously" + "SetInnerHTML"
        for ts_file in frontend_src.rglob("*.ts*"):
            txt = ts_file.read_text(encoding="utf-8")
            assert banned_fe not in txt, f"Found {banned_fe} in {ts_file}"
            assert not re.search(r"innerHTML\s*=", txt), f"Found innerHTML assignment in {ts_file}"
