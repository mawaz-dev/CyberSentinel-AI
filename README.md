# CyberSentinel AI

FYP-scale defensive security analytics platform. Patch 02 adds optional PostgreSQL event persistence to the typed API foundation. No trained AI, authentication or production monitoring is implemented yet.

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

POST /api/v1/events stores a validated event; GET /api/v1/events?limit=50 returns recent events (maximum 100). Without DATABASE_URL, both endpoints return 503. The original validation endpoint remains nonpersistent. Never expose these unauthenticated endpoints publicly; use synthetic data only. Run the integration test with TEST_DATABASE_URL pointing to a dedicated migrated test database, not the development or production database. GitHub Actions provisions such a database.
