# Patch 10 — Historical threat analytics and incident reporting

## API contract

`GET /api/v1/analytics/threat-report?hours=24&end=2026-12-11T08:00:00Z`

- Requires an existing reader bearer credential (service or named identity).
- `hours` is an integer from 1 to 168, default 24. `end` is an optional
  timezone-aware timestamp (default: current UTC time). The window is
  half-open: [end - hours, end). Timestamps are normalized to UTC.
- The report is based on ingestion timestamps (`created_at`), not supplied
  occurrence timestamps (`occurred_at`), to include legacy events consistently.
- The response includes exact success/failure/total counts, a failure fraction
  in [0, 1] (null when empty), one hourly bin per requested hour starting at the
  window start, and the top 10 actions ranked by count then name. The
  `other_action_events` field preserves the omitted count.
- The complete window must contain at most 10,000 events. Overflow yields 413;
  query a shorter interval rather than treating a partial sample as complete.
  Invalid inputs return 422, unavailable storage returns 503.

## Explainable incident candidates

The fixed rule `failed-login-burst-v1` flags at least five failed `login`
events for the same actor within a UTC clock-aligned 15-minute bucket
intersected with the requested window. Only observed in-window records count.
Candidates are ranked by failure count descending, then start time and actor
ascending. Each includes its interval, exact failed-login count and up to ten
lowest event IDs as evidence; the evidence truncation flag indicates when
additional relevant records exist. The response shows at most twenty candidates,
with exact overall candidate count and a truncation flag.

No baseline comparison, attack attribution, calibrated probability, or
automatic blocking is implied by this rule. A forgotten password can cause a
candidate; a burst across quarter-hour boundaries or unrelated event spelling
can evade it. Correlation of repeated records, event-time analytics, persistent
incident lifecycle and notification delivery remain future work. The report is
generated on demand and is not a persisted incident record.

## Implementation and safety

The storage query uses the existing created-at index, parameterized bounds, an
explicit limit of 10,001 (overflow detection), and a five-second statement
timeout. A successful bounded read records an existing `analyze` audit entry
in the same database transaction; overflow does not audit a successful access.
All aggregation uses the same fetched rows, so totals and findings share a
single query snapshot. No new schema or credentials are required. Success
responses have Cache-Control: no-store. Treat actor labels as potentially
sensitive; keep reports local and do not distribute raw evidence externally.

## Reproduce

Apply all four existing migrations, configure database and reader/writer
credentials, and start the server on loopback as described in the README.

```sh
curl -H "Authorization: Bearer ${SENTINEL_READER_TOKEN}" \
  "http://127.0.0.1:8000/api/v1/analytics/threat-report?hours=24"
```

Use the writer API to insert synthetic login attempts before requesting a
report. The report shows ingestion-time evidence from the chosen interval.
For deterministic historical examples use the tests' synthetic fixtures.

Run `python -m pytest -q` from backend. Unit tests cover empty and nonempty
windows, thresholds, bucket boundaries, ranking, evidence caps, authorization,
input validation and sanitized errors. PostgreSQL integration tests check
half-open time bounds and audit creation, and overflow with no success audit.
These test fixtures are not evidence of real-world detection efficacy.
