from datetime import datetime, timedelta, timezone
import os
from uuid import uuid4

import psycopg
import pytest
from fastapi.testclient import TestClient
from app import storage
from app.main import app
from app.threat_report import build_report, MAX_EVENTS

client = TestClient(app)
READ = {"Authorization": "Bearer " + "r"*40}
WRITE = {"Authorization": "Bearer " + "w"*40}
PATH = "/api/v1/analytics/threat-report"
START = datetime(2026, 1, 1, 0, 7, tzinfo=timezone.utc)
END = START + timedelta(hours=2)


def event(event_id, minute=0, actor="demo", action="login", outcome="failure"):
    return dict(id=event_id, actor=actor, action=action, outcome=outcome,
                created_at=START + timedelta(minutes=minute))


@pytest.fixture(autouse=True)
def credentials(monkeypatch):
    monkeypatch.setenv("SENTINEL_READER_TOKEN", "r"*40)
    monkeypatch.setenv("SENTINEL_WRITER_TOKEN", "w"*40)


def test_empty_window_has_zero_bins_and_no_rate():
    r = build_report([], START, END)
    assert r.totals.total == 0
    assert r.failure_rate is None
    assert [b.total for b in r.hourly] == [0, 0]
    assert not r.candidates
    assert r.hourly[0].end == r.hourly[1].start


def test_exact_counts_and_hourly_boundaries():
    r = build_report([event(1), event(2, 59, outcome="success"), event(3, 60, action="logout")], START, END)
    assert r.totals.model_dump() == {"total": 3, "success": 1, "failure": 2}
    assert r.failure_rate == pytest.approx(2/3)
    assert [b.total for b in r.hourly] == [2, 1]
    assert [(a.action, a.total) for a in r.actions] == [("login", 2), ("logout", 1)]


def test_bursts_are_actor_and_quarter_hour_scoped():
    rows = [event(i) for i in range(1, 6)]
    rows += [event(i, minute=8) for i in range(6, 10)]  # next quarter-hour
    rows += [event(i, actor="other") for i in range(10, 14)]
    rows += [event(14, action="logout"), event(15, outcome="success")]
    r = build_report(rows, START, END)
    assert r.candidate_count == 1
    item = r.candidates[0]
    assert item.actor == "demo" and item.failed_logins == 5
    assert item.bucket_start == START  # clipped to report window
    assert item.bucket_end == START.replace(minute=15)
    assert item.evidence_event_ids == [1, 2, 3, 4, 5]
    assert not item.evidence_truncated


def test_burst_evidence_truncated_and_order_deterministic():
    rows = [event(i) for i in range(12, 0, -1)]
    rows += [event(i, actor="other") for i in range(13, 19)]
    r = build_report(rows, START, END)
    assert [c.actor for c in r.candidates] == ["demo", "other"]
    assert r.candidates[0].evidence_event_ids == list(range(1, 11))
    assert r.candidates[0].failed_logins == 12
    assert r.candidates[0].evidence_truncated


def test_output_caps_and_exact_other_counts():
    rows = [event(i*5+j+1, actor=f"a{i:02}") for i in range(25) for j in range(5)]
    rows.extend(event(200+i, action=f"action-{i:02}") for i in range(15))
    report = build_report(rows, START, END)
    assert report.candidate_count == 25 and report.candidates_truncated
    assert len(report.candidates) == 20
    assert report.candidates[0].actor == "a00"
    assert len(report.actions) == 10
    assert sum(a.total for a in report.actions) + report.other_action_events == report.totals.total


@pytest.mark.parametrize("minute", [-1, 120])
def test_out_of_window_rejected(minute):
    with pytest.raises(ValueError, match="outside"):
        build_report([event(1, minute)], START, END)


def test_report_refuses_over_budget():
    with pytest.raises(ValueError, match="event count"):
        build_report([event(1)] * (MAX_EVENTS+1), START, END)


@pytest.mark.parametrize("query", ["hours=0", "hours=169", "hours=1.5", "end=2026-01-01T00:00:00"])
def test_input_bounds(query):
    assert client.get(PATH+"?"+query, headers=READ).status_code == 422


def test_api_authentication():
    assert client.get(PATH).status_code == 401
    assert client.get(PATH, headers=WRITE).status_code == 403


def test_api_normalizes_tz_and_audits_via_storage(monkeypatch):
    seen = []
    def sample(start, end, principal):
        seen.append((start, end, principal))
        return [event(1)]
    monkeypatch.setattr(storage, "historical_events", sample)
    r = client.get(PATH, params={"hours": 2, "end": "2026-01-01T07:07:00+05:00"}, headers=READ)
    assert r.status_code == 200 and r.json()["totals"]["total"] == 1
    assert seen == [(START, END, "service:reader")]
    assert r.headers["cache-control"] == "no-store"


@pytest.mark.parametrize("error,status", [(storage.ReportTooLarge(), 413),
                                         (storage.StorageDisabled(), 503),
                                         (psycopg.OperationalError("secret details"), 503)])
def test_api_sanitizes_storage_failure(monkeypatch, error, status):
    def fail(*args):
        raise error
    monkeypatch.setattr(storage, "historical_events", fail)
    r = client.get(PATH, headers=READ)
    assert r.status_code == status
    assert "secret details" not in r.text


def test_postgres_window_half_open_and_audit(monkeypatch):
    dsn = os.environ.get("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("requires dedicated migrated PostgreSQL test database")
    monkeypatch.setenv("DATABASE_URL", dsn)
    actor = "report-" + uuid4().hex
    # Historical interval deliberately distinct from other tests' current timestamps.
    start = datetime(2001, 3, 4, 0, 0, tzinfo=timezone.utc)
    end = start + timedelta(hours=1)
    try:
        with psycopg.connect(dsn) as conn:
            ids = []
            for ts in [start-timedelta(microseconds=1), *([start]*5), end]:
                row = conn.execute(
                    "INSERT INTO security_events(actor, action, outcome, created_at) "
                    "VALUES(%s,'login','failure',%s) RETURNING id", (actor, ts)
                ).fetchone()
                ids.append(row[0])
            before = conn.execute("SELECT COALESCE(MAX(id),0) FROM event_access_audit").fetchone()[0]
        response = client.get(PATH, params={"hours": 1, "end": end.isoformat()}, headers=READ)
        assert response.status_code == 200
        report = response.json()
        assert report["totals"]["total"] == 5
        assert report["candidates"][0]["evidence_event_ids"] == ids[1:-1]
        with psycopg.connect(dsn) as conn:
            assert conn.execute("SELECT count(*) FROM event_access_audit WHERE id>%s "
                                "AND principal='service:reader' AND operation='analyze'", (before,)).fetchone()[0] == 1
    finally:
        with psycopg.connect(dsn) as conn:
            conn.execute("DELETE FROM security_events WHERE actor=%s", (actor,))


def test_postgres_budget_overflow_does_not_audit(monkeypatch):
    dsn = os.environ.get("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("requires dedicated migrated PostgreSQL test database")
    monkeypatch.setenv("DATABASE_URL", dsn)
    monkeypatch.setattr("app.threat_report.MAX_EVENTS", 2)
    actor = "report-limit-" + uuid4().hex
    start = datetime(2001, 3, 5, 0, 0, tzinfo=timezone.utc)
    end = start + timedelta(hours=1)
    try:
        with psycopg.connect(dsn) as conn:
            for _ in range(3):
                conn.execute("INSERT INTO security_events(actor, action, outcome, created_at) "
                             "VALUES(%s,'login','failure',%s)", (actor, start))
            before = conn.execute("SELECT COALESCE(MAX(id),0) FROM event_access_audit").fetchone()[0]
        assert client.get(PATH, params={"hours": 1, "end": end.isoformat()}, headers=READ).status_code == 413
        with psycopg.connect(dsn) as conn:
            assert conn.execute("SELECT count(*) FROM event_access_audit WHERE id>%s "
                                "AND principal='service:reader' AND operation='analyze'", (before,)).fetchone()[0] == 0
    finally:
        with psycopg.connect(dsn) as conn:
            conn.execute("DELETE FROM security_events WHERE actor=%s", (actor,))
