"""Automated end-to-end tests for SentraShield AI backend, ML/SHAP, correlation, and RBAC."""

from __future__ import annotations

import os
from pathlib import Path

os.environ["FORCE_SQLITE"] = "true"
TEST_DB = Path(__file__).resolve().parent / "test_sentrashield.db"
os.environ["SQLITE_URL"] = f"sqlite:///{TEST_DB.as_posix()}"

import pytest
from fastapi.testclient import TestClient

from backend.main import app


@pytest.fixture(scope="module")
def client():
    if TEST_DB.exists():
        TEST_DB.unlink()
    with TestClient(app) as c:
        yield c
    if TEST_DB.exists():
        try:
            TEST_DB.unlink()
        except OSError:
            pass


def _auth_header(client: TestClient, username: str, password: str) -> dict[str, str]:
    res = client.post("/api/auth/login", json={"username": username, "password": password})
    assert res.status_code == 200, res.text
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


def test_health_and_seeded_models(client: TestClient):
    res = client.get("/api/health")
    assert res.status_code == 200
    assert res.json()["database_backend"] == "sqlite"

    headers = _auth_header(client, "admin", "Admin@123")
    models_res = client.get("/api/dashboard/models", headers=headers)
    assert models_res.status_code == 200
    models = models_res.json()
    assert len(models) == 3
    names = {m["model_name"] for m in models}
    assert names == {"Logistic Regression", "Random Forest", "XGBoost"}
    assert any(m["is_best"] for m in models)


def test_rbac_viewer_blocked_from_scanning_and_register(client: TestClient):
    reg = client.post(
        "/api/auth/register",
        json={
            "username": "new_viewer",
            "email": "new_viewer@sentrashield.ai",
            "password": "Password123!",
            "role": "viewer",
        },
    )
    assert reg.status_code == 201
    viewer_headers = {"Authorization": f"Bearer {reg.json()['access_token']}"}

    # Viewer can read dashboard
    dash = client.get("/api/dashboard/overview", headers=viewer_headers)
    assert dash.status_code == 200

    # Viewer cannot scan URLs or simulate attacks
    scan = client.post(
        "/api/url/scan",
        json={"url": "https://example.com"},
        headers=viewer_headers,
    )
    assert scan.status_code == 403

    sim = client.post("/api/events/simulate-attack", headers=viewer_headers)
    assert sim.status_code == 403


def test_live_url_scanner_with_shap_explanations(client: TestClient):
    headers = _auth_header(client, "analyst", "Analyst@123")

    phish = client.post(
        "/api/url/scan",
        json={
            "url": "http://paypal-secure-verify.192-168-1-5.tk/auth/login.php?session=abc123&confirm=1"
        },
        headers=headers,
    )
    assert phish.status_code == 200, phish.text
    p_data = phish.json()
    assert p_data["predicted_class"] == "malicious"
    assert 0.5 <= p_data["risk_score"] <= 1.0
    assert p_data["recommended_action"] in {"Flag / Investigate", "Block"}
    assert len(p_data["shap_explanations"]) >= 3

    benign = client.post(
        "/api/url/scan",
        json={"url": "https://docs.python.org/3/library/json.html"},
        headers=headers,
    )
    assert benign.status_code == 200, benign.text
    b_data = benign.json()
    assert b_data["predicted_class"] == "benign"
    assert b_data["risk_score"] <= 0.25
    assert b_data["recommended_action"] == "Allow"


def test_multi_stage_attack_simulator_and_correlation(client: TestClient):
    headers = _auth_header(client, "admin", "Admin@123")
    res = client.post(
        "/api/events/simulate-attack?target_user_id=viva.tester@corp.local",
        headers=headers,
    )
    assert res.status_code == 200, res.text
    data = res.json()
    assert data["target_user_id"] == "viva.tester@corp.local"
    assert len(data["stages"]) == 4

    inc = data["incident"]
    assert inc["event_count"] == 4
    assert inc["combined_risk_score"] >= 0.76
    assert inc["risk_level"] == "Critical"
    assert inc["recommended_action"] == "Block"
    assert "Phishing Email -> Malicious URL -> Suspicious Login -> Unusual Transaction" == inc["chain_summary"]
