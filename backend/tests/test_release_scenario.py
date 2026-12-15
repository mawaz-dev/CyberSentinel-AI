"""Exercise the complete defensive workflow using synthetic rows in the CI database."""
from datetime import datetime, timedelta, timezone
import os
from uuid import uuid4

import psycopg
import pytest
from fastapi.testclient import TestClient

from app import alerts, identity
from app.main import app
from app.version import VERSION

client = TestClient(app)
READ = {"Authorization":"Bearer " + "r"*40}
WRITE = {"Authorization":"Bearer " + "w"*40}
START = datetime(2003,2,3,12,0,tzinfo=timezone.utc)
END = START + timedelta(minutes=15)


def test_release_metadata():
    assert VERSION == "1.0.0"
    assert client.get("/health").json()["version"] == VERSION
    assert client.get("/openapi.json").json()["info"]["version"] == VERSION


@pytest.mark.skipif(not os.getenv("TEST_DATABASE_URL"), reason="requires dedicated migrated PostgreSQL")
def test_full_research_lifecycle(monkeypatch):
    dsn = os.environ["TEST_DATABASE_URL"]
    monkeypatch.setenv("DATABASE_URL",dsn)
    monkeypatch.setenv("SENTINEL_READER_TOKEN","r"*40)
    monkeypatch.setenv("SENTINEL_WRITER_TOKEN","w"*40)
    actor = "release-" + uuid4().hex
    name = "release_" + uuid4().hex
    token = identity.create_identity(name,"analyst")
    auth = {"Authorization":"Bearer "+token}
    try:
        assert client.get("/ready").json() == {"status":"ready"}
        # Public ingestion path creates genuine persisted and audited events;
        # the test moves only its own synthetic fixture into a known closed bucket.
        ids = []
        for _ in range(6):
            response = client.post("/api/v1/events",headers=WRITE,
                                   json={"actor":actor,"action":"login","outcome":"failure"})
            assert response.status_code == 201
            ids.append(response.json()["id"])
        with psycopg.connect(dsn) as conn:
            conn.execute("UPDATE security_events SET created_at=%s WHERE id=ANY(%s)",(START,ids))
        assert alerts.scan(now=END,buckets=1,threshold=5)["new_alerts"] == 1
        report = client.get("/api/v1/analytics/threat-report",params={"hours":1,"end":END.isoformat()},headers=READ)
        assert report.status_code == 200
        assert any(c["actor"] == actor and c["failed_logins"] == 6 for c in report.json()["candidates"])
        feed = client.get("/api/v1/alerts",headers=READ).json()
        alert = next(a for a in feed["alerts"] if a["actor"] == actor)
        assert alert["evidence_event_ids"] == ids
        r = client.post("/api/v1/incidents",headers=auth,json={"actor":actor,"bucket_start":START.isoformat()})
        assert r.status_code == 201 and r.json()["evidence_event_ids"] == ids
        incident_path = f"/api/v1/incidents/{r.json()['id']}"
        assert client.post(f"/api/v1/alerts/{alert['id']}/acknowledge",headers=auth).status_code == 200
        assert client.patch(incident_path+"/status",headers=auth,json={"expected_version":1,"status":"investigating","reason":"triage_started"}).status_code == 200
        assert client.patch(incident_path+"/status",headers=auth,json={"expected_version":2,"status":"resolved","reason":"confirmed_reviewed"}).status_code == 200
        history = client.get(incident_path+"/history",headers=READ).json()
        assert [e["to_status"] for e in history] == ["open","investigating","resolved"]
        assert all(e["principal"] == "identity:"+name for e in history)
        assert identity.revoke_identity(name)
        assert client.patch(incident_path+"/status",headers=auth,json={"expected_version":2,"status":"resolved","reason":"confirmed_reviewed"}).status_code == 401
    finally:
        with psycopg.connect(dsn) as conn:
            conn.execute("DELETE FROM alert_access_audit WHERE alert_id IN (SELECT id FROM security_alerts WHERE actor=%s) OR principal=%s",(actor,"identity:"+name))
            conn.execute("DELETE FROM incident_audit WHERE incident_id IN (SELECT id FROM incidents WHERE actor=%s) OR principal=%s",(actor,"identity:"+name))
            conn.execute("DELETE FROM security_alerts WHERE actor=%s",(actor,))
            conn.execute("DELETE FROM incidents WHERE actor=%s",(actor,))
            conn.execute("DELETE FROM event_access_audit WHERE event_id IN (SELECT id FROM security_events WHERE actor=%s)",(actor,))
            conn.execute("DELETE FROM security_events WHERE actor=%s",(actor,))
            conn.execute("DELETE FROM service_identities WHERE name=%s",(name,))
