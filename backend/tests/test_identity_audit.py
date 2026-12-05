import os
import secrets

import psycopg
import pytest
from fastapi.testclient import TestClient

from app import identity
from app.main import app

client = TestClient(app)
EVENT = {"actor": "synthetic", "action": "login", "outcome": "failure"}


@pytest.fixture(autouse=True)
def credentials(monkeypatch):
    monkeypatch.setenv("SENTINEL_READER_TOKEN", "r" * 40)
    monkeypatch.setenv("SENTINEL_WRITER_TOKEN", "w" * 40)


def headers(token):
    return {"Authorization": "Bearer " + token}


def test_identity_read_and_scope(monkeypatch):
    monkeypatch.setattr(identity, "lookup_identity", lambda token: {"name": "analyst", "role": "reader"})
    seen = []
    monkeypatch.setattr("app.storage.recent_events", lambda limit, principal: seen.append(principal) or [])
    assert client.get("/api/v1/events", headers=headers("csai_example")).status_code == 200
    assert seen == ["identity:analyst"]
    assert client.post("/api/v1/events", json=EVENT, headers=headers("csai_example")).status_code == 403


def test_unknown_identity(monkeypatch):
    monkeypatch.setattr(identity, "lookup_identity", lambda token: None)
    assert client.get("/api/v1/events", headers=headers("csai_unknown")).status_code == 401


def test_invalid_identity_name():
    with pytest.raises(ValueError):
        identity.create_identity("Not valid", "reader")


def test_digest():
    assert len(identity.token_digest("example")) == 64
    assert identity.token_digest("example") != identity.token_digest("different")


@pytest.mark.skipif(not os.environ.get("TEST_DATABASE_URL"), reason="requires migrated test database")
def test_named_identity_audit_and_revocation(monkeypatch):
    dsn = os.environ["TEST_DATABASE_URL"]
    monkeypatch.setenv("DATABASE_URL", dsn)
    name = "test_" + secrets.token_hex(6)
    token = identity.create_identity(name, "writer")
    event_id = None
    try:
        response = client.post("/api/v1/events", json=EVENT, headers=headers(token))
        assert response.status_code == 201
        event_id = response.json()["id"]
        with psycopg.connect(dsn) as conn:
            row = conn.execute("SELECT token_digest FROM service_identities WHERE name=%s", (name,)).fetchone()
            assert row[0] == identity.token_digest(token)
            assert conn.execute(
                "SELECT operation FROM event_access_audit WHERE principal=%s AND event_id=%s",
                ("identity:" + name, event_id),
            ).fetchone() == ("write",)
        assert identity.revoke_identity(name)
        assert client.post("/api/v1/events", json=EVENT, headers=headers(token)).status_code == 401
    finally:
        with psycopg.connect(dsn) as conn:
            conn.execute("DELETE FROM event_access_audit WHERE principal=%s", ("identity:" + name,))
            if event_id is not None:
                conn.execute("DELETE FROM security_events WHERE id=%s", (event_id,))
            conn.execute("DELETE FROM service_identities WHERE name=%s", (name,))
