# Security log ingestion (Patch 08)

## API

POST /api/v1/events/ingest requires a writer bearer credential.
The JSON envelope has source_format and records (an array of JSON strings).
One format applies to the entire batch. Each record is independently parsed
so duplicate JSON object keys can be rejected. Array size: 1–100. Each
record: 1–4096 characters. This bounds accepted records, not incoming
HTTP bytes; enforce transport-level request size limits at deployment.

Two explicit, vendor-neutral adapters are supported:

| Format | Fields | Mapping |
| --- | --- | --- |
| normalized-json | actor, action, outcome, occurred_at | Canonical action and outcome |
| auth-json | username, event, result, timestamp | sign_in → login; sign_out → logout; password_change → password_change; allowed → success; denied → failure |

All four fields are required strings, with no unknown fields. Actor identifiers
are case-sensitive, nonblank, at most 128 characters, with no surrounding
whitespace or Unicode control/format characters. Canonical action uses
lowercase ASCII letters, digits, periods, underscores and hyphens (starts
with a letter, at most 64 characters). Outcome is success or failure.

Timestamps use an RFC3339 subset: date, T, hours/minutes/seconds, optional
1–6 fractional digits and Z or a known numeric UTC offset. Unknown offset
(-00:00), leap seconds, invalid dates and missing timezone are rejected.
Occurrence timestamps normalize to UTC; created_at records ingestion time.

## Persistence and response

Run migration 004 after 001–003. The new nullable columns occurred_at and
source_format preserve normalized metadata while keeping old rows compatible.
A successful POST returns 201 and the inserted event objects in submitted
order, with generated id, ingestion time and source metadata. Existing
GET /api/v1/events preserves its legacy response shape.

All records are validated before the database connection is opened for
persistence. A parser failure returns 422 with a zero-based record index
and generic explanation. Envelope validation can return standard framework
422 errors. No partial successes: each event and its write audit entry are
inserted in one transaction, and failures return 503 without database details.

Batches are append-only; retrying may create duplicates (no idempotency key
or source-event ID). Source timestamps and actor identifiers are collector
assertions, not independently authenticated event facts. Existing anomaly
analysis samples login records by ingestion ID, not occurred_at.

## Privacy and testing

No raw log strings, passwords or arbitrary extra fields are stored. Submit
only authorized, minimized or synthetic identifiers; API framework error
responses or external request logs may include request data. Do not submit
credentials or sensitive raw logs.

Run python -m pytest -q from backend after installing requirements-evaluation.txt.
Set TEST_DATABASE_URL to a dedicated migrated PostgreSQL test database to
exercise real insert/read/audit behavior and rollback. GitHub CI applies all
four migrations before testing. The rollback regression deliberately raises
an error after writing the second audit row and verifies no event/audit
rows from that transaction remain.
