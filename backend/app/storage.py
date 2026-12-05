"""PostgreSQL event storage for authorized local research."""
import os
from contextlib import contextmanager

import psycopg
from psycopg.rows import dict_row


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
