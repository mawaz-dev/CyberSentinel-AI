from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import os
from uuid import uuid4

import psycopg
import pytest
from fastapi.testclient import TestClient

from app import identity, incidents, storage
from app.main import app

client = TestClient(app)
PATH = "/api/v1/incidents"
READ = {"Authorization": "Bearer " + "r" * 40}
WRITE = {"Authorization": "Bearer " + "w" * 40}
ANALYST = {"Authorization": "Bearer csai_example"}
START = datetime(2000, 1, 1, 12, 0, tzinfo=timezone.utc)
PAYLOAD = {"actor": "synthetic", "bucket_start": START.isoformat()}
TRIAGE = {"expected_version": 1, "status": "investigating", "reason": "triage_started"}


@pytest.fixture(autouse=True)
def credentials(monkeypatch):
    monkeypatch.setenv("SENTINEL_READER_TOKEN", "r" * 40)
    monkeypatch.setenv("SENTINEL_WRITER_TOKEN", "w" * 40)


@pytest.fixture
def mock_analyst(monkeypatch):
    monkeypatch.setattr(identity, "lookup_identity",
                        lambda token: {"name": "reviewer", "role": "analyst"})


@pytest.mark.parametrize("headers,status", [({}, 401), (READ, 403), (WRITE, 403)])
def test_mutations_require_named_analyst(headers, status):
    assert client.post(PATH, json=PAYLOAD, headers=headers).status_code == status
    assert client.patch(PATH + "/1/status", json=TRIAGE, headers=headers).status_code == status


def test_reader_access_and_analyst_read_scope(monkeypatch, mock_analyst):
    seen = []
    monkeypatch.setattr(incidents, "page_incidents",
                        lambda status, before_id, limit, principal:
                        seen.append(principal) or {"incidents": [], "next_before_id": None})
    assert client.get(PATH, headers=WRITE).status_code == 403
    assert client.get(PATH, headers=READ).status_code == 200
    result = client.get(PATH, headers=ANALYST)
    assert result.status_code == 200
    assert result.headers["cache-control"] == "no-store"
    assert seen == ["service:reader", "identity:reviewer"]
    assert client.post("/api/v1/events", headers=ANALYST,
                       json={"actor":"synthetic", "action":"login","outcome":"failure"}).status_code == 403


@pytest.mark.parametrize("bucket", ["2000-01-01T12:01:00Z", "2000-01-01T12:00:00",
                                    "9999-12-31T23:45:00Z", "2000-01-01T12:00:01Z"])
def test_reject_invalid_buckets(mock_analyst, bucket):
    assert client.post(PATH, headers=ANALYST,
                       json={**PAYLOAD, "bucket_start": bucket}).status_code == 422


def test_canonical_timezone_and_server_owned_evidence(mock_analyst, monkeypatch):
    seen = []
    def register(request, principal):
        seen.append((request.bucket_start, principal))
        raise incidents.NotCandidate()
    monkeypatch.setattr(incidents, "register", register)
    response = client.post(PATH, headers=ANALYST,
                           json={**PAYLOAD, "bucket_start": "2000-01-01T17:00:00+05:00"})
    assert response.status_code == 422
    assert seen == [(START, "identity:reviewer")]
    assert client.post(PATH, headers=ANALYST,
                       json={**PAYLOAD, "evidence_event_ids": [1,2,3,4,5]}).status_code == 422
    assert len(seen) == 1


@pytest.mark.parametrize("error,status", [(incidents.IncidentNotFound(),404),
                                          (incidents.Conflict(),409),
                                          (storage.ReportTooLarge(),413),
                                          (storage.StorageDisabled(),503),
                                          (psycopg.OperationalError("private dsn"),503)])
def test_error_mapping(mock_analyst, monkeypatch, error, status):
    def fail(*args):
        raise error
    monkeypatch.setattr(incidents, "review", fail)
    response = client.patch(PATH + "/1/status", json=TRIAGE, headers=ANALYST)
    assert response.status_code == status
    assert "private dsn" not in response.text


@pytest.mark.parametrize("current,target,reason,allowed", [
    ("open","investigating","triage_started",True),
    ("open","resolved","confirmed_reviewed",False),
    ("investigating","resolved","confirmed_reviewed",True),
    ("open","dismissed","benign",True),
    ("investigating","dismissed","insufficient_evidence",True),
    ("open","investigating","benign",False),
    ("resolved","open","triage_started",False),
    ("dismissed","investigating","triage_started",False),
])
def test_transition_matrix(current, target, reason, allowed):
    assert incidents.allowed_transition(current,target,reason) == allowed


@pytest.fixture
def db_case(monkeypatch):
    dsn = os.environ.get("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("requires dedicated migrated PostgreSQL test database")
    monkeypatch.setenv("DATABASE_URL", dsn)
    name = "test_incident_" + uuid4().hex
    token = identity.create_identity(name, "analyst")
    actor = "incident-" + uuid4().hex
    headers = {"Authorization": "Bearer " + token}
    try:
        yield dsn, name, actor, headers
    finally:
        with psycopg.connect(dsn) as conn:
            conn.execute("DELETE FROM incident_audit WHERE incident_id IN "
                         "(SELECT id FROM incidents WHERE actor=%s) OR principal=%s",
                         (actor, "identity:" + name))
            conn.execute("DELETE FROM incidents WHERE actor=%s", (actor,))
            conn.execute("DELETE FROM security_events WHERE actor=%s", (actor,))
            conn.execute("DELETE FROM service_identities WHERE name=%s", (name,))


def seed(dsn, actor, count):
    with psycopg.connect(dsn) as conn:
        ids = [conn.execute("INSERT INTO security_events(actor,action,outcome,created_at) "
                           "VALUES(%s,'login','failure',%s) RETURNING id",
                           (actor, START)).fetchone()[0] for _ in range(count)]
        # Same actor but outside the half-open bucket, or wrong action/outcome.
        for ts, action, outcome in [(START-timedelta(microseconds=1),"login","failure"),
                                    (START+timedelta(minutes=15),"login","failure"),
                                    (START,"login","success"),(START,"logout","failure")]:
            conn.execute("INSERT INTO security_events(actor,action,outcome,created_at) VALUES(%s,%s,%s,%s)",
                         (actor,action,outcome,ts))
        return ids


def test_postgres_lifecycle_dedup_evidence_and_revocation(db_case):
    dsn, name, actor, headers = db_case
    ids = seed(dsn, actor, 12)
    payload = {**PAYLOAD, "actor": actor}
    created = client.post(PATH, json=payload, headers=headers)
    assert created.status_code == 201, created.text
    incident = created.json()
    assert incident["failed_logins"] == 12 and incident["evidence_event_ids"] == ids[:10]
    assert incident["status"] == "open" and incident["version"] == 1
    path = f"{PATH}/{incident['id']}"
    duplicate = client.post(PATH, json=payload, headers=headers)
    assert duplicate.status_code == 200 and duplicate.json() == incident
    page = client.get(PATH, params={"limit":1,"status":"open"}, headers=READ).json()
    assert page["incidents"][0]["id"] == incident["id"]
    assert client.get(path, headers=READ).json() == incident
    assert client.patch(path+"/status", headers=headers, json={**TRIAGE,"status":"resolved",
                        "reason":"confirmed_reviewed"}).status_code == 409
    result = client.patch(path+"/status", headers=headers, json=TRIAGE)
    assert result.status_code == 200 and result.json()["version"] == 2
    assert client.patch(path+"/status", headers=headers, json=TRIAGE).status_code == 409
    resolved = client.patch(path+"/status", headers=headers, json={
        "expected_version":2,"status":"resolved","reason":"confirmed_reviewed"})
    assert resolved.status_code == 200 and resolved.json()["version"] == 3
    history = client.get(path+"/history", headers=READ).json()
    assert [e["operation"] for e in history] == ["create","transition","transition"]
    assert [e["to_status"] for e in history] == ["open","investigating","resolved"]
    assert all(e["principal"] == "identity:" + name for e in history)
    assert client.patch(path+"/status", headers=headers, json={
        "expected_version":3,"status":"dismissed","reason":"benign"}).status_code == 409
    with psycopg.connect(dsn) as conn:
        assert conn.execute("SELECT count(*) FROM incident_audit WHERE incident_id=%s AND operation='create'",
                            (incident["id"],)).fetchone()[0] == 1
    assert identity.revoke_identity(name)
    assert client.post(PATH, json=payload, headers=headers).status_code == 401


def test_postgres_below_threshold_and_audit_rollback(db_case, monkeypatch):
    dsn, name, actor, headers = db_case
    seed(dsn, actor, 4)
    payload = {**PAYLOAD, "actor": actor}
    assert client.post(PATH, json=payload, headers=headers).status_code == 422
    with psycopg.connect(dsn) as conn:
        conn.execute("INSERT INTO security_events(actor,action,outcome,created_at)"
                     " VALUES(%s,'login','failure',%s)", (actor, START))
    def fail(*args, **kwargs):
        raise psycopg.OperationalError("audit unavailable")
    with monkeypatch.context() as m:
        m.setattr(incidents, "audit", fail)
        assert client.post(PATH, json=payload, headers=headers).status_code == 503
    with psycopg.connect(dsn) as conn:
        assert conn.execute("SELECT count(*) FROM incidents WHERE actor=%s",(actor,)).fetchone()[0] == 0
    created = client.post(PATH, json=payload, headers=headers).json()
    path = f"{PATH}/{created['id']}"
    with monkeypatch.context() as m:
        m.setattr(incidents, "audit", fail)
        assert client.patch(path+"/status", json=TRIAGE, headers=headers).status_code == 503
    assert client.get(path, headers=READ).json()["status"] == "open"


def test_postgres_concurrent_review_has_one_winner(db_case):
    dsn, name, actor, headers = db_case
    seed(dsn, actor, 5)
    request = incidents.IncidentRequest(actor=actor, bucket_start=START)
    principal = "identity:" + name
    with ThreadPoolExecutor(max_workers=2) as executor:
        registered = list(executor.map(lambda _: incidents.register(request, principal), range(2)))
    assert registered[0][0]["id"] == registered[1][0]["id"]
    assert sorted(created for _, created in registered) == [False, True]
    incident_id = registered[0][0]["id"]
    def change(_):
        try:
            return incidents.review(incident_id, incidents.ReviewRequest(**TRIAGE), principal)["version"]
        except incidents.Conflict:
            return 0
    with ThreadPoolExecutor(max_workers=2) as executor:
        assert sorted(executor.map(change, range(2))) == [0, 2]
    assert len(incidents.get_history(incident_id, principal)) == 2
