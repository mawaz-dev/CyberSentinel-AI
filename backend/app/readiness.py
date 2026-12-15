"""Readiness is separate from process liveness and does not expose schema details."""
import psycopg
from app import storage
from app.migrate import discover, expected, ledger, MigrationError


def ready():
    try:
        with storage.connection() as conn:
            conn.execute("SET LOCAL statement_timeout = '3s'")
            return ledger(conn) == expected(discover())
    except (storage.StorageDisabled, psycopg.Error, MigrationError, OSError, UnicodeError):
        return False
