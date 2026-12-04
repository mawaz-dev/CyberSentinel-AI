from datetime import datetime, timezone
import os

import psycopg
import pytest
from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)
READ = {"Authorization": "Bearer " + "r"*40}
WRITE = {"Authorization": "Bearer " + "w"*40}

@pytest.fixture(autouse=True)
def credentials(monkeypatch):
    monkeypatch.setenv("SENTINEL_READER_TOKEN", "r"*40)
    monkeypatch.setenv("SENTINEL_WRITER_TOKEN", "w"*40)

EVENT = {"actor": "synthetic-user", "action": "login", "outcome": "failure"}


def test_storage_disabled(monkeypatch):
    monkeypatch.delenv("DATABASE_URL", raising=False)
    assert client.post("/api/v1/events", json=EVENT, headers=WRITE).status_code == 503
    assert client.get("/api/v1/events", headers=READ).status_code == 503


def test_invalid_limit():
    assert client.get("/api/v1/events?limit=101", headers=READ).status_code == 422


def test_insert_response(monkeypatch):
    monkeypatch.setattr("app.storage.insert_event", lambda **kw: {
        **kw, "id": 1, "created_at": datetime.now(timezone.utc)
    })
    response = client.post("/api/v1/events", json=EVENT, headers=WRITE)
    assert response.status_code == 201
    assert response.json()["id"] == 1


def test_database_failure(monkeypatch):
    def fail(**kw):
        raise psycopg.OperationalError("private connection details")
    monkeypatch.setattr("app.storage.insert_event", fail)
    response = client.post("/api/v1/events", json=EVENT, headers=WRITE)
    assert response.status_code == 503
    assert "private connection details" not in response.text


@pytest.mark.skipif(not os.environ.get("TEST_DATABASE_URL"), reason="requires dedicated migrated PostgreSQL test database")
def test_postgres_roundtrip(monkeypatch):
    monkeypatch.setenv("DATABASE_URL", os.environ["TEST_DATABASE_URL"])
    response = client.post("/api/v1/events", json=EVENT, headers=WRITE)
    assert response.status_code == 201
    event_id = response.json()["id"]
    try:
        result = client.get("/api/v1/events?limit=100", headers=READ)
        assert result.status_code == 200
        assert any(row["id"] == event_id for row in result.json())
    finally:
        with psycopg.connect(os.environ["TEST_DATABASE_URL"]) as conn:
            conn.execute("DELETE FROM security_events WHERE id = %s", (event_id,))
