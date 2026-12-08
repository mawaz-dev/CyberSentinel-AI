import json
import os
from datetime import datetime, timezone
from uuid import uuid4

import psycopg
import pytest
from fastapi.testclient import TestClient

from app import storage
from app.ingestion import InvalidRecord, normalize_record
from app.main import app

client = TestClient(app)
URL = "/api/v1/events/ingest"
WRITE = {"Authorization": "Bearer " + "w" * 40}
READ = {"Authorization": "Bearer " + "r" * 40}
SAMPLE = {"username": "Alice", "event": "sign_in", "result": "denied",
          "timestamp": "2026-12-08T18:30:00+05:00"}


@pytest.fixture(autouse=True)
def credentials(monkeypatch):
    monkeypatch.setenv("SENTINEL_READER_TOKEN", "r" * 40)
    monkeypatch.setenv("SENTINEL_WRITER_TOKEN", "w" * 40)


def batch(*records, source="auth-json"):
    return {"source_format": source, "records": [json.dumps(r) for r in records]}


def test_auth_adapter_and_utc():
    event = normalize_record(json.dumps(SAMPLE), "auth-json")
    assert (event.actor, event.action, event.outcome) == ("Alice", "login", "failure")
    assert event.occurred_at == datetime(2026, 12, 8, 13, 30, tzinfo=timezone.utc)


def test_normalized_adapter():
    event = normalize_record(json.dumps({
        "actor": "Case-Sensitive", "action": "file.read", "outcome": "success",
        "occurred_at": "2026-12-08T01:02:03.123Z",
    }), "normalized-json")
    assert event.actor == "Case-Sensitive"
    assert event.source_format == "normalized-json"
    assert event.occurred_at.microsecond == 123000


@pytest.mark.parametrize("changes", [
    {"username": ""}, {"username": "  Alice"}, {"username": "a\n"},
    {"username": "a\u0000b"}, {"username": "x"*129}, {"username": 4},
    {"event": "unknown"}, {"result": "unknown"}, {"password": "secret"},
    {"timestamp": "2026-12-08T18:30:00"}, {"timestamp": "2026-02-30T12:00:00Z"},
    {"timestamp": "2026-12-08T12:00:00+01:99"},
    {"timestamp": "2026-12-08T12:00:00-00:00"},
])
def test_bad_fields(changes):
    with pytest.raises(InvalidRecord):
        normalize_record(json.dumps({**SAMPLE, **changes}), "auth-json")


@pytest.mark.parametrize("raw", ["", "x"*4097, "{", "[]", '{"x":1,"x":2}', '{"x":NaN}'])
def test_bad_record(raw):
    with pytest.raises(InvalidRecord):
        normalize_record(raw, "auth-json")


def test_endpoint_scope_and_batch_limits():
    payload = batch(SAMPLE)
    assert client.post(URL, json=payload).status_code == 401
    assert client.post(URL, json=payload, headers=READ).status_code == 403
    assert client.post(URL, json=batch(), headers=WRITE).status_code == 422
    assert client.post(URL, json=batch(*([SAMPLE]*101)), headers=WRITE).status_code == 422


def test_endpoint_rejects_whole_batch_before_storage(monkeypatch):
    def fail(*args):
        pytest.fail("invalid batch reached storage")
    monkeypatch.setattr(storage, "insert_event_batch", fail)
    response = client.post(URL, json=batch(SAMPLE, {**SAMPLE, "result": "private-token"}), headers=WRITE)
    assert response.status_code == 422
    assert response.json()["detail"]["record_index"] == 1
    assert "private-token" not in response.text


def test_endpoint_normalizes_before_storage(monkeypatch):
    def save(events, principal):
        assert principal == "service:writer"
        assert [e.action for e in events] == ["login", "logout"]
        return [dict(vars(event), id=i+1, created_at=datetime.now(timezone.utc))
                for i, event in enumerate(events)]
    monkeypatch.setattr(storage, "insert_event_batch", save)
    response = client.post(URL, json=batch(SAMPLE, {**SAMPLE, "event": "sign_out"}), headers=WRITE)
    assert response.status_code == 201
    assert [row["id"] for row in response.json()] == [1, 2]
    assert response.json()[0]["source_format"] == "auth-json"


def test_no_storage(monkeypatch):
    monkeypatch.delenv("DATABASE_URL", raising=False)
    assert client.post(URL, json=batch(SAMPLE), headers=WRITE).status_code == 503


@pytest.fixture
def postgres(monkeypatch):
    dsn = os.environ.get("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("requires dedicated migrated PostgreSQL test database")
    monkeypatch.setenv("DATABASE_URL", dsn)
    actor = "ingest-" + uuid4().hex
    yield dsn, actor
    with psycopg.connect(dsn) as conn:
        conn.execute("DELETE FROM event_access_audit WHERE event_id IN "
                     "(SELECT id FROM security_events WHERE actor=%s)", (actor,))
        conn.execute("DELETE FROM security_events WHERE actor=%s", (actor,))


def test_postgres_batch_roundtrip(postgres):
    dsn, actor = postgres
    payload = batch({**SAMPLE, "username": actor}, {**SAMPLE, "username": actor, "result": "allowed"})
    response = client.post(URL, json=payload, headers=WRITE)
    assert response.status_code == 201
    ids = [row["id"] for row in response.json()]
    with psycopg.connect(dsn) as conn:
        rows = conn.execute("SELECT outcome, occurred_at, source_format FROM security_events "
                            "WHERE id=ANY(%s) ORDER BY id", (ids,)).fetchall()
        assert [row[0] for row in rows] == ["failure", "success"]
        assert all(row[1] == datetime(2026, 12, 8, 13, 30, tzinfo=timezone.utc) for row in rows)
        assert all(row[2] == "auth-json" for row in rows)
        assert conn.execute("SELECT count(*) FROM event_access_audit WHERE event_id=ANY(%s) "
                            "AND principal='service:writer' AND operation='write'", (ids,)).fetchone()[0] == 2
    result = client.get("/api/v1/events?limit=100", headers=READ)
    assert result.status_code == 200
    assert set(ids) <= {row["id"] for row in result.json()}


def test_postgres_rolls_back_events_and_audits_on_late_failure(postgres, monkeypatch):
    dsn, actor = postgres
    original = storage.record_audit
    seen = []

    def audit_then_fail(conn, principal, operation, event_id):
        seen.append(event_id)
        original(conn, principal, operation, event_id)
        if len(seen) == 2:
            raise psycopg.OperationalError("simulated late failure")

    monkeypatch.setattr(storage, "record_audit", audit_then_fail)
    response = client.post(URL, json=batch(*([{**SAMPLE, "username": actor}]*2)), headers=WRITE)
    assert response.status_code == 503
    assert "simulated late failure" not in response.text
    assert len(seen) == 2
    with psycopg.connect(dsn) as conn:
        assert conn.execute("SELECT count(*) FROM security_events WHERE actor=%s", (actor,)).fetchone()[0] == 0
        assert conn.execute("SELECT count(*) FROM event_access_audit WHERE event_id=ANY(%s)", (seen,)).fetchone()[0] == 0
