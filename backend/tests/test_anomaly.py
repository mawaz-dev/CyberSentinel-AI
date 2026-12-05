import pytest
from fastapi.testclient import TestClient

from app.anomaly import analyze
from app.main import app

client = TestClient(app)


def events(actor, count, outcome="success"):
    return [{"actor": actor, "action": "login", "outcome": outcome} for _ in range(count)]


def test_failure_burst():
    result = analyze(events("alice", 40), events("alice", 8, "failure"))
    finding = result["findings"][0]
    assert finding["actor"] == "alice"
    assert finding["baseline_source"] == "actor"
    assert finding["observed_failures"] == 8
    assert finding["tail_probability"] < finding["alert_threshold"]


def test_normal_and_small_activity():
    history = events("alice", 40)
    assert not analyze(history, events("alice", 10))["findings"]
    assert not analyze(history, events("alice", 2, "failure"))["findings"]


def test_new_actor_pooled_baseline():
    result = analyze(events("alice", 40), events("new", 8, "failure"))
    assert result["findings"][0]["baseline_source"] == "pooled"


def test_insufficient_and_empty():
    assert analyze(events("alice", 3), events("alice", 8, "failure"))["status"] == "insufficient_baseline"
    assert analyze(events("alice", 40), [])["status"] == "no_recent_logins"


def test_nonlogin_ignored():
    history = [{"actor": "alice", "action": "read", "outcome": "success"}] * 100
    assert analyze(history, events("alice", 8, "failure"))["status"] == "insufficient_baseline"


@pytest.fixture
def reader(monkeypatch):
    monkeypatch.setenv("SENTINEL_READER_TOKEN", "r"*40)
    monkeypatch.setenv("SENTINEL_WRITER_TOKEN", "w"*40)
    return {"Authorization": "Bearer " + "r"*40}


def test_api_auth_bounds_and_evidence(monkeypatch, reader):
    seen = []
    def sample(baseline_limit, evaluation_limit, principal):
        seen.append((baseline_limit, evaluation_limit, principal))
        return events("alice", 40), events("alice", 8, "failure")
    monkeypatch.setattr("app.storage.analysis_sample", sample)
    assert client.get("/api/v1/analytics/anomalies").status_code == 401
    assert client.get("/api/v1/analytics/anomalies", headers={"Authorization": "Bearer " + "w"*40}).status_code == 403
    assert client.get("/api/v1/analytics/anomalies?evaluation_limit=101", headers=reader).status_code == 422
    response = client.get("/api/v1/analytics/anomalies?baseline_limit=40&evaluation_limit=8", headers=reader)
    assert response.status_code == 200
    assert seen == [(40, 8, "service:reader")]
    assert response.json()["findings"][0]["observed_failures"] == 8


def test_api_missing_storage(monkeypatch, reader):
    monkeypatch.delenv("DATABASE_URL", raising=False)
    assert client.get("/api/v1/analytics/anomalies", headers=reader).status_code == 503


def test_postgres_analysis_sample_and_audit(monkeypatch, reader):
    import os
    import uuid
    import psycopg

    dsn = os.environ.get("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("requires dedicated migrated PostgreSQL test database")
    monkeypatch.setenv("DATABASE_URL", dsn)
    actor = "analysis-" + uuid.uuid4().hex
    try:
        with psycopg.connect(dsn) as conn:
            for outcome in ["success"] * 30 + ["failure"] * 8:
                conn.execute(
                    "INSERT INTO security_events(actor, action, outcome) VALUES (%s, 'login', %s)",
                    (actor, outcome),
                )
            before = conn.execute("SELECT COALESCE(MAX(id),0) FROM event_access_audit").fetchone()[0]
        response = client.get("/api/v1/analytics/anomalies?baseline_limit=30&evaluation_limit=8", headers=reader)
        assert response.status_code == 200
        finding = response.json()["findings"][0]
        assert finding["actor"] == actor
        assert finding["baseline_logins"] == 30
        assert finding["observed_failures"] == 8
        with psycopg.connect(dsn) as conn:
            assert conn.execute(
                "SELECT count(*) FROM event_access_audit WHERE id > %s AND principal='service:reader' AND operation='analyze'",
                (before,),
            ).fetchone()[0] == 1
    finally:
        with psycopg.connect(dsn) as conn:
            conn.execute("DELETE FROM security_events WHERE actor=%s", (actor,))
