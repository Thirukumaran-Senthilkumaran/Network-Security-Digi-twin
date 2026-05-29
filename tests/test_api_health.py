"""Smoke test: FastAPI app starts and /health returns 200."""

from fastapi.testclient import TestClient

from api.main import app


def test_health_endpoint_returns_ok():
    client = TestClient(app)
    response = client.get("/health/")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert "version" in body


def test_readiness_endpoint():
    client = TestClient(app)
    response = client.get("/health/ready")
    assert response.status_code == 200
    assert response.json() == {"ready": True}


def test_protected_route_requires_token():
    client = TestClient(app)
    response = client.get("/auth/me")
    assert response.status_code == 401


def test_protected_route_accepts_mock_token():
    client = TestClient(app)
    response = client.get("/auth/me", headers={"Authorization": "Bearer mock-token-demo"})
    assert response.status_code == 200
    body = response.json()
    assert body["user_id"] == "mock-user-0001"
