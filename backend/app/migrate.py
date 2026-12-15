"""Apply trusted bundled PostgreSQL migrations with an atomic checksum ledger."""
from dataclasses import dataclass
from hashlib import sha256
import os
from pathlib import Path
import re
import sys

import psycopg
from psycopg.rows import dict_row

MIGRATIONS = Path(__file__).resolve().parents[1] / "migrations"
LOCK_KEY = 12026013


class MigrationError(Exception):
    pass


@dataclass(frozen=True)
class Migration:
    version: int
    name: str
    digest: str
    sql: str


def discover(directory=MIGRATIONS):
    migrations = []
    for path in sorted(directory.glob("*.sql")):
        match = re.fullmatch(r"(\d{3})_[a-z0-9_]+\.sql", path.name)
        if not match or int(match[1]) != len(migrations) + 1:
            raise MigrationError("Migration numbering is invalid")
        raw = path.read_bytes()
        sql = raw.decode("utf-8").strip()
        if not sql.startswith("BEGIN;") or not sql.endswith("COMMIT;"):
            raise MigrationError("Migration must have a transaction wrapper")
        migrations.append(Migration(int(match[1]), path.name, sha256(raw).hexdigest(),
                                    sql[len("BEGIN;"):-len("COMMIT;")].strip()))
    if not migrations:
        raise MigrationError("No migrations found")
    return migrations


def expected(migrations):
    return [(m.version, m.name, m.digest) for m in migrations]


def ledger(conn):
    return [(row["version"], row["name"], row["sha256"]) for row in conn.execute(
        "SELECT version,name,sha256 FROM schema_migrations ORDER BY version"
    ).fetchall()]


def apply(conn, migrations):
    """Requires an autocommit connection. Session advisory lock prevents two migrators."""
    if not conn.autocommit:
        raise MigrationError("Autocommit connection required")
    if not conn.execute("SELECT pg_try_advisory_lock(%s) AS locked", (LOCK_KEY,)).fetchone()["locked"]:
        raise MigrationError("Another migration process is active")
    try:
        conn.execute("CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, "
                     "name TEXT NOT NULL UNIQUE, sha256 CHAR(64) NOT NULL, applied_at TIMESTAMPTZ "
                     "NOT NULL DEFAULT CURRENT_TIMESTAMP)")
        applied = ledger(conn)
        if applied != expected(migrations)[:len(applied)]:
            raise MigrationError("Migration history differs from bundled files")
        count = 0
        for migration in migrations[len(applied):]:
            with conn.transaction():
                conn.execute("SET LOCAL lock_timeout = '5s'")
                conn.execute("SET LOCAL statement_timeout = '60s'")
                conn.execute(migration.sql, prepare=False)
                conn.execute("INSERT INTO schema_migrations(version,name,sha256) VALUES(%s,%s,%s)",
                             (migration.version,migration.name,migration.digest))
            count += 1
        return count
    finally:
        conn.execute("SELECT pg_advisory_unlock(%s)", (LOCK_KEY,))


def run(dsn):
    with psycopg.connect(dsn, autocommit=True, connect_timeout=3, row_factory=dict_row) as conn:
        return apply(conn, discover())


def main():
    dsn = os.getenv("DATABASE_URL")
    if not dsn:
        print("DATABASE_URL is required", file=sys.stderr)
        return 1
    try:
        print(f"New migrations applied: {run(dsn)}")
    except (MigrationError, psycopg.Error, OSError, UnicodeError):
        print("Migration failed; inspect local schema and migration history.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
