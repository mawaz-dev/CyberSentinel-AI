from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import os
from uuid import uuid4

import psycopg
import pytest
from fastapi.testclient import TestClient

from app import alerts, identity, storage
from app.main import app

client = TestClient(app)
PATH = "/api/v1/alerts"
READ = {"Authorization": "Bearer " + "r"*40}
WRITE = {"Authorization": "Bearer " + "w"*40}
START = datetime(2002, 1, 2, 12, 0, tzinfo=timezone.utc)
END = START + timedelta(minutes=15)


@pytest.fixture(autouse=True)
def settings(monkeypatch):
    monkeypatch.setenv("SENTINEL_READER_TOKEN", "r"*40)
    monkeypatch.setenv("SENTINEL_WRITER_TOKEN", "w"*40)


def test_window_uses_completed_quarters_and_utc():
    assert alerts.scan_window(END + timedelta(minutes=3), 1, 5) == (START, END)
    offset = timezone(timedelta(hours=5, minutes=30))
    assert alerts.scan_window(END.astimezone(offset), 1, 5) == (START, END)


@pytest.mark.parametrize("buckets,threshold", [(0,5),(97,5),(1,4),(1,10001),(True,5),(1,5.5)])
def test_invalid_config(buckets, threshold):
    with pytest.raises(ValueError):
        alerts.scan_window(END,buckets,threshold)


def test_grouping_threshold_and_deterministic_evidence():
    rows = [{"id":i,"actor":"a","created_at":START} for i in range(12,0,-1)]
    rows += [{"id":i,"actor":"b","created_at":START} for i in range(13,17)]
    match = alerts.candidates(rows, START, END, 5)
    assert len(match) == 1 and match[0][1:] == ("a",START,5,12,list(range(1,11)))
    assert not alerts.candidates(rows, START, END, 13)
    with pytest.raises(ValueError):
        alerts.candidates([{"id":1,"actor":"a","created_at":END}],START,END,5)


def test_cli_status_and_safe_errors(monkeypatch,capsys):
    monkeypatch.setattr(alerts,"scan",lambda **kw: {"new_alerts":1})
    assert alerts.main(["--threshold","6"]) == 0
    assert '"new_alerts": 1' in capsys.readouterr().out
    def fail(**kw):
        raise psycopg.OperationalError("secret connection")
    monkeypatch.setattr(alerts,"scan",fail)
    assert alerts.main([]) == 1
    assert "secret" not in capsys.readouterr().err
    with pytest.raises(SystemExit) as exc:
        alerts.main(["--interval","1"])
    assert exc.value.code == 2


def test_api_scopes_and_limits(monkeypatch):
    monkeypatch.setattr(alerts,"list_alerts",lambda *args: {"alerts":[],"next_before_id":None})
    assert client.get(PATH).status_code == 401
    assert client.get(PATH,headers=WRITE).status_code == 403
    resp = client.get(PATH,headers=READ)
    assert resp.status_code == 200 and resp.headers["cache-control"] == "no-store"
    assert client.get(PATH+"?limit=101",headers=READ).status_code == 422
    assert client.get(PATH+"/analyst-access",headers=READ).status_code == 403
    assert client.post(PATH+"/1/acknowledge",headers=READ).status_code == 403
    assert client.post(PATH+"/1/acknowledge",headers=WRITE).status_code == 403
    monkeypatch.setattr(identity,"lookup_identity",lambda t: {"name":"reviewer","role":"analyst"})
    named = {"Authorization":"Bearer csai_test"}
    assert client.get(PATH+"/analyst-access",headers=named).json() == {"can_review":True}
    def missing(*args):
        raise alerts.AlertNotFound()
    monkeypatch.setattr(alerts,"acknowledge",missing)
    assert client.post(PATH+"/1/acknowledge",headers=named).status_code == 404


@pytest.fixture
def case(monkeypatch):
    dsn = os.environ.get("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("requires dedicated migrated PostgreSQL database")
    monkeypatch.setenv("DATABASE_URL",dsn)
    name = "alert_test_" + uuid4().hex
    token = identity.create_identity(name,"analyst")
    actor = "alert-" + uuid4().hex
    try:
        yield dsn,actor,name,{"Authorization":"Bearer "+token}
    finally:
        with psycopg.connect(dsn) as conn:
            conn.execute("DELETE FROM alert_access_audit WHERE alert_id IN "
                         "(SELECT id FROM security_alerts WHERE actor=%s) OR principal=%s",
                         (actor,"identity:"+name))
            conn.execute("DELETE FROM security_alerts WHERE actor=%s",(actor,))
            conn.execute("DELETE FROM security_events WHERE actor=%s",(actor,))
            conn.execute("DELETE FROM service_identities WHERE name=%s",(name,))


def seed(dsn,actor,count):
    with psycopg.connect(dsn) as conn:
        ids = [conn.execute("INSERT INTO security_events(actor,action,outcome,created_at) "
                            "VALUES(%s,'login','failure',%s) RETURNING id",(actor,START)).fetchone()[0]
               for _ in range(count)]
        for ts,action,outcome in [(END,"login","failure"),(START-timedelta(microseconds=1),"login","failure"),
                                  (START,"login","success"),(START,"other","failure")]:
            conn.execute("INSERT INTO security_events(actor,action,outcome,created_at) VALUES(%s,%s,%s,%s)",
                         (actor,action,outcome,ts))
        return ids


def test_postgres_scan_dedup_acknowledgment_and_feed(case):
    dsn,actor,name,headers = case
    ids = seed(dsn,actor,12)
    assert alerts.scan(now=END,buckets=1,threshold=13)["new_alerts"] == 0
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: alerts.scan(now=END,buckets=1,threshold=6),range(2)))
    assert sorted(r["new_alerts"] for r in results) == [0,1]
    assert alerts.scan(now=END,buckets=1,threshold=5)["new_alerts"] == 0
    page = client.get(PATH+"?unacknowledged=true",headers=READ)
    assert page.status_code == 200
    alert = next(a for a in page.json()["alerts"] if a["actor"] == actor)
    assert alert["failed_logins"] == 12 and alert["threshold"] == 6
    assert alert["evidence_event_ids"] == ids[:10]
    path = f"{PATH}/{alert['id']}/acknowledge"
    first = client.post(path,headers=headers)
    assert first.status_code == 200 and first.json()["acknowledged_by"] == "identity:"+name
    assert client.post(path,headers=headers).json() == first.json()
    assert all(a["id"] != alert["id"] for a in client.get(PATH+"?unacknowledged=true",headers=READ).json()["alerts"])
    assert any(a["id"] == alert["id"] for a in client.get(PATH,headers=READ).json()["alerts"])
    with psycopg.connect(dsn) as conn:
        assert conn.execute("SELECT count(*) FROM alert_access_audit WHERE alert_id=%s AND operation='acknowledge'",
                            (alert["id"],)).fetchone()[0] == 1
    assert identity.revoke_identity(name)
    assert client.post(path,headers=headers).status_code == 401


def test_postgres_overflow_creates_no_alert(case,monkeypatch):
    dsn,actor,name,headers = case
    seed(dsn,actor,7)
    monkeypatch.setattr(alerts,"MAX_EVENTS",6)
    with pytest.raises(storage.ReportTooLarge):
        alerts.scan(now=END,buckets=1,threshold=5)
    with psycopg.connect(dsn) as conn:
        assert conn.execute("SELECT count(*) FROM security_alerts WHERE actor=%s",(actor,)).fetchone()[0] == 0
