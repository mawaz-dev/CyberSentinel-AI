# CyberSentinel AI

**v1.0.0 local research prototype** — FYP-scale defensive security analytics platform.
Includes PostgreSQL event ingestion, scoped service identities, explainable login
analytics, offline phishing URL triage, persistent incident review and in-app
alerting, a local dashboard, container deployment and reproducible synthetic
evaluation. See [release notes](docs/release-v1.md), [research report](docs/research-report.md)
and [demonstration](docs/demo.md). No production monitoring, deployed ML model,
external notification delivery or real-world effectiveness claim is made.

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

## Explainable anomaly analysis (Patch 05)

Apply `backend/migrations/003_login_analysis_index.sql` using the same psql command pattern as the previous migrations. With a reader bearer credential, call `GET /api/v1/analytics/anomalies?baseline_limit=500&evaluation_limit=50`. This reads at most 2,100 login events, divides newest ingestion IDs into an evaluation cohort and older IDs into a baseline cohort, and records an analysis access audit.

The statistical model estimates a Laplace-smoothed historical failure rate by actor (or pools the baseline for actors with fewer than ten historical logins). It flags a sufficiently large failure burst using a binomial upper-tail statistic with correction for the number of evaluated actors. Findings report observations, expected failures and baseline source. At least ten historical login events and three recent logins per evaluated actor are required. A result with no findings is not a guarantee of safety.

This is an explainable statistical baseline, not a production attack classifier or an Isolation Forest. Login events are ordered by ingestion ID, not event time; non-login actions and IP/device context are not modeled. Binomial independence and stationarity assumptions can fail. Patch 06 evaluates this baseline on synthetic data, not real incident logs.


## Offline ML research benchmark (Patch 06)

From `backend/`:

```sh
pip install -r requirements-evaluation.txt
python -m app.evaluation --seed 42
python -m pytest -q
```

The benchmark fits a real scikit-learn Isolation Forest on routine synthetic login
windows and calibrates its alert threshold on a separate routine cohort. Both
methods are then evaluated on the same unseen routine, benign high-volume and
injected failure-burst windows. The JSON report includes confusion counts,
precision, recall, F1, false-positive rate and scenario-specific alerts.

The optional evaluation dependencies are installed in CI; the API itself does not
load or serve the model. See [evaluation protocol and example results](docs/evaluation.md).

## Offline phishing URL triage (Patch 07)

A reader-authorized POST endpoint accepts an absolute HTTP(S) URL and returns
a bounded heuristic score, low/medium/high triage level, and explanatory
indicators. It does not resolve DNS, follow redirects, open a URL, or store the
submitted URL. Example using a reserved demonstration domain:

```sh
curl -X POST http://127.0.0.1:8000/api/v1/analytics/phishing-url \
  -H "Authorization: Bearer ${SENTINEL_READER_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"url":"https://example.test/"}'
```

The score is a rule-based review aid, not an ML prediction, reputation check,
or probability of phishing. Low risk does not establish safety.
See [URL triage protocol](docs/phishing-triage.md) for the input contract,
rules and limitations.

## Batch security log ingestion (Patch 08)

Apply `backend/migrations/004_log_ingestion.sql` after the previous migrations
using the same psql procedure. The authenticated writer endpoint accepts up to
100 JSON-encoded records per request, validates the entire batch before
writing and stores normalized events together with their audit entries in a
single PostgreSQL transaction.

```sh
curl -X POST http://127.0.0.1:8000/api/v1/events/ingest \
  -H "Authorization: Bearer ${SENTINEL_WRITER_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"source_format":"auth-json","records":["{\"username\":\"synthetic-user\",\"event\":\"sign_in\",\"result\":\"denied\",\"timestamp\":\"2026-12-08T18:30:00+05:00\"}"]}'
```

See [log ingestion contract](docs/log-ingestion.md) for both supported formats,
limits, UTC handling and transactional behavior. Existing login analytics
consume normalized login events in ingestion-ID order.

## Local security monitoring dashboard (Patch 09)

After the database migrations and reader/writer token configuration, start
the API as described above and open http://127.0.0.1:8000/dashboard.
Enter a reader bearer token and select **Connect / refresh**.

The console displays counts and failure share for up to 100 recent ingestion
records, an outcome-filtered event table, statistical login anomaly findings
and an on-demand offline URL triage form. It makes same-origin authenticated
API requests and does not persist credentials or use external assets.
Clear the session before leaving the device. See [dashboard design and
verification](docs/dashboard.md).

Frontend regression checks (Node.js 22+; no npm install required), from backend:

```sh
node --check app/dashboard/console.mjs
node --test tests/dashboard/*.test.mjs
```

## Historical threat report (Patch 10)

Use the reader-authenticated `GET /api/v1/analytics/threat-report` endpoint to
summarize 1–168 hours of ingestion-time event history, with exact counts, hourly
buckets, action rankings and evidence-backed failed-login review candidates.
The complete window is capped at 10,000 events; a larger window is refused, not
sampled silently. No migration beyond Patch 08 is necessary.

```sh
curl -H "Authorization: Bearer ${SENTINEL_READER_TOKEN}" \
  "http://127.0.0.1:8000/api/v1/analytics/threat-report?hours=24"
```

The JSON report is available via the API (not yet a dashboard panel). The
deterministic rule produces review candidates rather than confirmed incidents,
and does not persist them or send alerts. See [report design](docs/threat-report.md).

## Persistent incident review (Patch 11)

Apply `backend/migrations/005_incidents.sql` and provision a named analyst
using `python -m app.identity create reviewer analyst` from backend.
Register complete quarter-hour login-burst candidates through
`POST /api/v1/incidents`; the server verifies stored evidence and deduplicates
by actor, rule and bucket. Reader credentials can list records and see review
history; only named analysts can change incident state. Version checks and
transactional audit records protect concurrent reviews.
See [incident API contract and migration guide](docs/incident-review.md).

## Automated review alerts and incident dashboard (Patch 12)

Apply `backend/migrations/006_alerts.sql`. With the database configured, run
`python -m app.alerts --threshold 5 --buckets 4 --interval 30` from backend in
a separate terminal. The worker generates deduplicated local login-burst
notifications from completed UTC buckets. Open the dashboard with reader
or named analyst credentials to view outstanding alerts and incidents.
Analysts can register incidents, acknowledge alerts and review lifecycle
transitions. See [alerting setup, API and limitations](docs/alerting.md).

## Container deployment (Patch 13)

Use the dedicated loopback-only Docker Compose stack and checked migration
runner described in [deployment and recovery](docs/deployment.md).
The database is not exposed and the API and alert worker run as nonroot
containers. Back up and test restoration before changing an existing database.
