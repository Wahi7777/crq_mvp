from fastapi.testclient import TestClient

from app.main import app


client = TestClient(app)


def test_health_endpoint_returns_ok_true() -> None:
    response = client.get("/api/health")
    assert response.status_code == 200
    data = response.json()
    assert data == {"ok": True}

