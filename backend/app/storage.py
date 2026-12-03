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


def insert_event(actor: str, action: str, outcome: str) -> dict:
    with connection() as conn:
        row = conn.execute(
            """INSERT INTO security_events (actor, action, outcome)
               VALUES (%s, %s, %s)
               RETURNING id, actor, action, outcome, created_at""",
            (actor, action, outcome),
        ).fetchone()
    return row


def recent_events(limit: int) -> list[dict]:
    with connection() as conn:
        return conn.execute(
            """SELECT id, actor, action, outcome, created_at
               FROM security_events ORDER BY id DESC LIMIT %s""",
            (limit,),
        ).fetchall()
