from dataclasses import replace
import os
from uuid import uuid4

import psycopg
from psycopg.rows import dict_row
from psycopg import sql
import pytest
from fastapi.testclient import TestClient

from app import migrate
from app.main import app


def test_migration_discovery_is_ordered_and_transaction_wrapped():
    files = migrate.discover()
    assert [m.version for m in files] == list(range(1, len(files)+1))
    assert all(len(m.digest) == 64 and not m.sql.startswith("BEGIN;") for m in files)


def test_migration_refuses_gap_and_missing_wrapper(tmp_path):
    p = tmp_path / "002_test.sql"
    p.write_text("BEGIN; SELECT 1; COMMIT;")
    with pytest.raises(migrate.MigrationError):
        migrate.discover(tmp_path)
    p.rename(tmp_path / "001_test.sql")
    (tmp_path / "001_test.sql").write_text("SELECT 1;")
    with pytest.raises(migrate.MigrationError):
        migrate.discover(tmp_path)


def test_readiness_unconfigured(monkeypatch):
    monkeypatch.delenv("DATABASE_URL", raising=False)
    c = TestClient(app)
    assert c.get("/health").status_code == 200
    r = c.get("/ready")
    assert r.status_code == 503 and r.json() == {"status":"not_ready"}
    assert r.headers["cache-control"] == "no-store"


@pytest.mark.skipif(not os.getenv("TEST_DATABASE_URL"), reason="requires dedicated PostgreSQL")
def test_migrations_repeat_checksum_and_failure_rollback(monkeypatch):
    dsn = os.environ["TEST_DATABASE_URL"]
    monkeypatch.setenv("DATABASE_URL",dsn)
    c = TestClient(app)
    assert c.get("/ready").status_code == 200
    files = migrate.discover()
    schema = "migration_test_" + uuid4().hex
    with psycopg.connect(dsn, autocommit=True, row_factory=dict_row) as conn:
        conn.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))
        try:
            conn.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(schema)))
            assert migrate.apply(conn,files) == len(files)
            assert migrate.apply(conn,files) == 0
            assert migrate.ledger(conn) == migrate.expected(files)
            with pytest.raises(migrate.MigrationError):
                migrate.apply(conn,[replace(files[0],digest="0"*64),*files[1:]])
            failed = migrate.Migration(len(files)+1,"999_failed.sql","f"*64,
                                        "CREATE TABLE should_rollback(id int); SELECT 1/0;")
            with pytest.raises(psycopg.Error):
                migrate.apply(conn,[*files,failed])
            assert migrate.ledger(conn) == migrate.expected(files)
            assert conn.execute("SELECT to_regclass('should_rollback') AS name").fetchone()["name"] is None
        finally:
            conn.execute("SET search_path TO public")
            conn.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema)))
