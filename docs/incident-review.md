# Patch 11 — Persistent incident review

## Local setup
Apply migrations 001–005 in order. For an existing migrated database, apply
`005_incidents.sql` with the same psql command used for earlier migrations.
Keep the API bound to loopback and configure the existing independent reader
and writer environment tokens. Create a named analyst from `backend/`:

```sh
python -m app.identity create reviewer analyst
```

Store the printed bearer token securely in a local secret store. An analyst
can use the reader endpoints (including the historical threat report) and
register/review incidents; readers may view them, and writers cannot access
or change them. The analyst role is available only through named identities,
not a shared environment token. Existing readers/writers keep their scopes.
Revocation applies to subsequent requests.

## Contract
1. Query `GET /api/v1/analytics/threat-report` for review candidates.
2. For a candidate, use its actor and the start of its **full UTC quarter-hour**
   (round the report's possibly clipped start down to a multiple of 15 minutes).
   Wait until that quarter-hour has ended.
3. `POST /api/v1/incidents` with analyst authorization and a JSON body like
   `{"actor":"synthetic-user","bucket_start":"2000-01-01T12:00:00Z"}`.
   This example requires matching stored synthetic events. The API checks
   existing ingestion timestamps rather than accepting client-supplied evidence.
   At least five failed login events for that actor in the full half-open bucket
   are required. More than 10,000 matching events returns 413; none or too few
   returns 422. A new incident returns 201; an existing rule/actor/bucket key
   returns 200 with the unchanged incident. The first qualifying snapshot
   retains the exact observed count and up to ten lowest event IDs. Later
   arriving or removed events do not rewrite the snapshot. IDs are historical
   references, not foreign keys, so evidence may be unavailable after retention.
4. `GET /api/v1/incidents?status=open&limit=50` lists newest IDs first.
   Pass the returned non-null `next_before_id` as `before_id` for the next page;
   limit is 1–100. Pages are not a consistent cross-request snapshot.
   `GET /api/v1/incidents/{id}` returns a single incident.
5. `PATCH /api/v1/incidents/{id}/status` with analyst authorization and a body
   containing the current `expected_version`, target `status`, and `reason`.
   Example: `{"expected_version":1,"status":"investigating","reason":"triage_started"}`.
   Allowed transitions:

| From | To | Reason |
| --- | --- | --- |
| open | investigating | triage_started |
| investigating | resolved | confirmed_reviewed |
| open or investigating | dismissed | benign or insufficient_evidence |

The two terminal states cannot be reopened in this patch. A stale version or
invalid transition returns 409. There is no automated blocking/remediation,
and a resolved review denotes an analyst decision, not proof of remediation.
Free-text notes are deliberately omitted to avoid persisting secrets.
`GET /api/v1/incidents/{id}/history` returns initial registration and up to
two transitions with server-derived principal, version, reason and time.
Unknown incidents return 404. Database failures return 503 without connection
details. Successful incident reads have Cache-Control: no-store.

## Persistence and security
The unique rule/actor/bucket key makes registration idempotent even when
analysts race. Review uses a row lock plus an expected version check. Each
successful create, duplicate read, list, detail, history and transition
inserts a corresponding incident audit entry in the same transaction. Audit
failure rolls back a mutation; denied/failed operations are not success
audits. Queries are parameterized and have a five-second statement timeout.
A partial index supports actor-specific failed-login evidence queries.
Audit logs are not tamper-proof against database administrators;
retention, external notification delivery and production
security hardening remain future work. Patch 12 adds local notification delivery and dashboard incident controls; see [alerting](alerting.md).

## Verification
`cd backend && python -m pytest -q`. Tests without a database check role
boundaries, canonical bucket validation, error handling and transition rules.
With TEST_DATABASE_URL pointing to a dedicated migrated PostgreSQL database,
tests additionally exercise actual evidence matching and truncation,
deduplication, concurrent registration/review, lifecycle history, revocation
and rollback on audit failure. CI applies migration 005 before running tests.
