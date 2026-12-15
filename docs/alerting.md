# Patch 12 — Automated review alerts and incident dashboard

## Setup and running

Apply migrations 001–006 in order (existing Patch 11 deployments need only
`006_alerts.sql`). Use the same local database and reader/writer token
configuration as earlier patches. In a separate terminal from the API, run:

```sh
cd backend
# Set DATABASE_URL with your local database configuration securely.
python -m app.alerts --threshold 5 --buckets 4 --interval 30
```

The worker scans automatically every 30 seconds (configurable 15–3600).
Omit `--interval` for a single scan; this can be scheduled by an operator.
Keep it running independently from the API; the server does not start it
implicitly. The default threshold is five failed logins per actor in a
closed 15-minute UTC ingestion-time bucket, configurable from 5 to 10,000.
The lookback is four completed buckets by default (1–96, maximum 24 hours).
The current incomplete bucket is excluded. Scans overlap to tolerate brief
delays and are safe to repeat. The worker prints only aggregate scan metadata,
never actor names, tokens or raw evidence. The operator must monitor output:
one-shot failures exit nonzero; a polling worker logs sanitized failures and
tries again at the next interval.

The complete scan permits at most 10,000 matching failed-login event rows.
Overflow refuses the entire scan with no inserted alerts; reduce the lookback.
At most ten lowest evidence IDs and the exact observed count are stored.
A unique rule/actor/bucket key prevents duplicate notifications across scans,
concurrent workers and threshold changes. The first qualifying snapshot is
immutable; late events or changed thresholds do not reclassify old alerts.

## Read and review

Visit `http://127.0.0.1:8000/dashboard`. Connect with a reader token for
read-only access or provision and use a named analyst credential:

```sh
python -m app.identity create reviewer analyst
```

The dashboard polls the latest 50 unacknowledged alerts and latest 50
incidents every 30 seconds while connected, without overlapping actions.
Manual refresh is also available. Analysts can register an incident from a
qualifying alert, acknowledge a notification, start an investigation, resolve
or dismiss with a controlled reason. Incident registration independently
rechecks real database evidence and uses the existing deduplication key.
Acknowledgment only marks the notification seen; it does not resolve an
incident. Readers can display lifecycle history. Credential capability is
checked by the API rather than inferred from token syntax; every mutation
is still independently authorized server-side. Tokens stay in page memory.
Clear or page exit stops polling and clears displayed data. All untrusted
values use text nodes; requests use an explicit same-origin method/path
allowlist, no cookies, and no redirects.

API endpoints:
- `GET /api/v1/alerts?unacknowledged=true&limit=50` (reader or analyst;
  optional `before_id`, newest first, max 100, null next cursor at end).
  Omit the filter to see acknowledged records too.
- `GET /api/v1/alerts/analyst-access` (named analyst only).
- `POST /api/v1/alerts/{id}/acknowledge` (named analyst only, no body).
  Successful first acknowledgment records principal, timestamp and audit
  in one transaction. Retries return the original record without another
  acknowledgment or audit entry. Successful feed reads are audited.
- Existing incident endpoints and optimistic version checks remain unchanged.

## Architecture and limits

Worker -> bounded failed-login query -> UTC bucket aggregation -> unique
PostgreSQL notification rows. Browser -> scoped read or analyst API ->
transactional acknowledgment or versioned incident review. No new browser
libraries or external notification provider is required. This is automated
**in-app** alert delivery, not email, SMS, push, webhooks or service-level
guaranteed real-time monitoring. The worker must be running; long downtime,
too-small lookbacks, over-budget scans and upstream event delays can miss
findings. A finite lookback does not provide guaranteed backlog recovery.
No automated response, blocking, or confirmed attack attribution follows
from alerts. Evidence references may expire under future retention policies.
Keep the research console local, and use synthetic or authorized data only.

## Tests

Run `python -m pytest -q` from backend and
`node --test tests/dashboard/*.test.mjs`. CI applies migration 006 against
a dedicated PostgreSQL service. Tests cover role boundaries, scan configuration,
bucket alignment, evidence ranking, threshold behavior, concurrent persistence,
acknowledgment idempotence, revocation, overflow, safe endpoint selection,
reader/analyst controls, polling and stale callback invalidation. The
dashboard DOM tests use a minimal harness, not end-to-end browser automation.
