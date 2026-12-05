import pytest
from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)
EVENT = {"actor":"demo","action":"login","outcome":"failure"}

@pytest.fixture(autouse=True)
def credentials(monkeypatch):
    monkeypatch.setenv("SENTINEL_READER_TOKEN", "r"*40)
    monkeypatch.setenv("SENTINEL_WRITER_TOKEN", "w"*40)

def headers(token):
    return {"Authorization": "Bearer " + token}

def test_missing_and_invalid():
    assert client.get("/api/v1/events").status_code == 401
    assert client.get("/api/v1/events", headers=headers("invalid")).status_code == 401

def test_role_separation(monkeypatch):
    monkeypatch.setattr("app.storage.recent_events", lambda limit, principal: [])
    assert client.get("/api/v1/events", headers=headers("r"*40)).status_code == 200
    assert client.get("/api/v1/events", headers=headers("w"*40)).status_code == 403
    assert client.post("/api/v1/events", json=EVENT, headers=headers("r"*40)).status_code == 403

def test_fail_closed(monkeypatch):
    monkeypatch.delenv("SENTINEL_WRITER_TOKEN")
    assert client.get("/api/v1/events", headers=headers("r"*40)).status_code == 503

def test_shared_key_rejected(monkeypatch):
    monkeypatch.setenv("SENTINEL_WRITER_TOKEN", "r"*40)
    assert client.get("/api/v1/events", headers=headers("r"*40)).status_code == 503
