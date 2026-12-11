"""PostgreSQL event storage for authorized local research."""
import os
from contextlib import contextmanager

import psycopg
from psycopg.rows import dict_row
from app.ingestion import MAX_RECORDS, NormalizedEvent


class StorageDisabled(Exception):
    pass


@contextmanager
def connection():
    dsn = os.environ.get("DATABASE_URL")
    if not dsn:
        raise StorageDisabled()
    with psycopg.connect(dsn, connect_timeout=3, row_factory=dict_row) as conn:
        yield conn


def insert_event(actor: str, action: str, outcome: str, principal: str) -> dict:
    with connection() as conn:
        row = conn.execute(
            """INSERT INTO security_events (actor, action, outcome)
               VALUES (%s, %s, %s)
               RETURNING id, actor, action, outcome, created_at""",
            (actor, action, outcome),
        ).fetchone()
        record_audit(conn, principal, "write", row["id"])
    return row


def recent_events(limit: int, principal: str) -> list[dict]:
    with connection() as conn:
        rows = conn.execute(
            """SELECT id, actor, action, outcome, created_at
               FROM security_events ORDER BY id DESC LIMIT %s""",
            (limit,),
        ).fetchall()
        record_audit(conn, principal, "read")
        return rows


def record_audit(conn, principal: str, operation: str, event_id: int | None = None):
    conn.execute(
        "INSERT INTO event_access_audit (principal, operation, event_id) VALUES (%s, %s, %s)",
        (principal, operation, event_id),
    )


def analysis_sample(baseline_limit: int, evaluation_limit: int, principal: str) -> tuple[list[dict], list[dict]]:
    """Read a bounded, disjoint login-event sample and audit the access."""
    with connection() as conn:
        rows = conn.execute(
            """SELECT id, actor, action, outcome, created_at
               FROM security_events WHERE action = 'login'
               ORDER BY id DESC LIMIT %s""",
            (baseline_limit + evaluation_limit,),
        ).fetchall()
        record_audit(conn, principal, "analyze")
    return rows[evaluation_limit:], rows[:evaluation_limit]


def insert_event_batch(events: list[NormalizedEvent], principal: str) -> list[dict]:
    """Store normalized events and per-event audit records in one transaction."""
    if not 1 <= len(events) <= MAX_RECORDS:
        raise ValueError("Invalid batch size.")
    rows = []
    with connection() as conn:
        for event in events:
            row = conn.execute(
                """INSERT INTO security_events (actor, action, outcome, occurred_at, source_format)
                   VALUES (%s, %s, %s, %s, %s)
                   RETURNING id, actor, action, outcome, created_at, occurred_at, source_format""",
                (event.actor, event.action, event.outcome, event.occurred_at, event.source_format),
            ).fetchone()
            record_audit(conn, principal, "write", row["id"])
            rows.append(row)
    return rows


class ReportTooLarge(Exception):
    """Requested time window exceeded the report event budget."""


def historical_events(start, end, principal: str) -> list[dict]:
    """Read a complete bounded time window, or refuse it rather than silently sample."""
    from app.threat_report import MAX_EVENTS

    with connection() as conn:
        conn.execute("SET LOCAL statement_timeout = '5s'")
        rows = conn.execute(
            """SELECT id, actor, action, outcome, created_at
               FROM security_events
               WHERE created_at >= %s AND created_at < %s
               ORDER BY created_at, id LIMIT %s""",
            (start, end, MAX_EVENTS + 1),
        ).fetchall()
        if len(rows) > MAX_EVENTS:
            raise ReportTooLarge()
        record_audit(conn, principal, "analyze")
        return rows
