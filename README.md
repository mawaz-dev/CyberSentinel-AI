# CyberSentinel AI

FYP-scale defensive security analytics platform. Patch 02 adds optional PostgreSQL event persistence to the typed API foundation. Patch 03 introduces scoped service bearer credentials. No trained AI or production monitoring is implemented yet.

## Quick start
Python 3.11+ recommended.

```sh
cd backend
python -m venv .venv
# Activate the virtual environment for your OS
pip install -r requirements.txt
python -m uvicorn app.main:app --host 127.0.0.1
python -m pytest
```

Open http://127.0.0.1:8000/docs for the interactive API. Use synthetic or authorized data only. The validation endpoint does not store events.

See [architecture](docs/architecture.md) and [roadmap](docs/roadmap.md).

## Local PostgreSQL setup (Patch 02)

From the repository root, choose a local alphanumeric password and export it as POSTGRES_PASSWORD. Then run:

```sh
docker compose up -d --wait
docker compose exec -T postgres psql -U sentinel -d sentinel -v ON_ERROR_STOP=1 < backend/migrations/001_security_events.sql
export DATABASE_URL="postgresql://sentinel:${POSTGRES_PASSWORD}@127.0.0.1:5432/sentinel"
cd backend
python -m uvicorn app.main:app --host 127.0.0.1
```

POST /api/v1/events stores a validated event; GET /api/v1/events?limit=50 returns recent events (maximum 100). Without DATABASE_URL, both endpoints return 503. The original validation endpoint remains nonpersistent. Persisted event endpoints require separate reader and writer bearer tokens. Keep the service local; use synthetic data only. Run the integration test with TEST_DATABASE_URL pointing to a dedicated migrated test database, not the development or production database. GitHub Actions provisions such a database.

## Local access control (Patch 03)
Generate two independent random tokens with `python -c "import secrets; print(secrets.token_urlsafe(32))"`. Set SENTINEL_READER_TOKEN and SENTINEL_WRITER_TOKEN in the server environment before starting it. Never commit tokens. Send the reader token as Authorization: Bearer TOKEN for GET events, and the writer token for POST events. Missing or invalid credentials return 401, wrong scope 403, missing/weak/shared configuration 503. Health and nonpersistent validation remain public. This is service-level authorization, not user accounts or JWT; use TLS and add rate limits, identity management and auditing before deployment.

## Named service identities and audit trail (Patch 04)
Apply the second migration after the first, even on an existing database:

```sh
docker compose exec -T postgres psql -U sentinel -d sentinel -v ON_ERROR_STOP=1 < backend/migrations/002_identity_audit.sql
cd backend
python -m app.identity create analyst reader
python -m app.identity create collector writer
# Store the printed secrets securely; use as bearer tokens.
python -m app.identity revoke collector
```

The operator CLI generates random credentials; PostgreSQL stores only SHA-256 digests. Legacy scoped environment credentials remain supported and must still be configured. Named identities can be revoked; a request already authorized may finish. Successful persisted event reads/writes record the server-derived identity and operation in the same transaction as the event query or change. Audit records exclude tokens and event payloads. Database administrators can review the audit table; it is not tamper-proof and does not record denied requests. No password login or JWT is implemented. This remains local research software.
