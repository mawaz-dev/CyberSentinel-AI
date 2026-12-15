# Patch 09: local monitoring console

## Design

The FastAPI server provides a public, data-free HTML/CSS/ES module shell at
`/dashboard`. Existing reader authorization remains responsible for access
to every data endpoint. Plain JavaScript was chosen instead of the initially
planned React SPA to avoid an additional build and package dependency chain;
the console is functional directly from the Python service.

| Panel | Existing endpoint | Behavior |
| --- | --- | --- |
| Events | GET /api/v1/events?limit=100 | Sample counts, failure proportion, UTC ingestion dates and outcome filter |
| Anomalies | GET /api/v1/analytics/anomalies | Baseline/evaluation counts, insufficient-data status, evidence table |
| URL triage | POST /api/v1/analytics/phishing-url | Score, risk label and explanatory indicators |

Panels handle errors separately and do not replace missing data with simulated
values. The event sample and anomaly sample are independent requests, so
they are not guaranteed to represent a single database snapshot. The failure
proportion is not an attack severity metric. The dashboard makes manual
refreshes, not continuous real-time monitoring.

## Security boundary

The reader bearer is typed into a password input and cleared from the input
after submission. Only page memory is used; there are no cookies, storage,
third-party scripts or remote assets. Clearing the session or leaving the
page aborts requests, invalidates stale callbacks and clears visible data.
Browser memory and network internals are not guaranteed to securely erase
secrets. The same-origin transport rejects redirects, opts out of caching,
and uses text-only rendering for untrusted input. The shell and enumerated
assets have a restrictive Content Security Policy, no-store, no-referrer
and nosniff headers. The existing API handles the credentials and audit
records; the UI does not grant permissions. URL triage never navigates to the
submitted URL. Do not enter URLs containing credentials, real tokens or
sensitive query strings. Use loopback binding, authorized data, and a trusted
browser; this is not a hardened public deployment.

## Verification

From backend, run `python -m pytest -q` and
`node --test tests/dashboard/*.test.mjs`. Python tests verify asset routing,
security headers and the reader boundary. Node tests cover sample
aggregation, filtering, UTC formatting, request options, sanitized API
errors, cancellation, rendering and console handlers in a simulated DOM. GitHub CI runs these alongside the
PostgreSQL integration suite. These automated checks are not a full browser
accessibility or end-to-end deployment audit.

Manual smoke test: start the migrated local server, write synthetic events
using the writer API, open /dashboard and connect using a reader token.
Confirm event totals and filter, anomaly status, and a reserved demo URL
such as https://example.test/. Clear the session and verify that tables and
credentials are empty again. Reconnect with a writer token to verify denial.

## Remaining work

Historical time-window aggregation, persistent incident records, alert
workflow, rate limiting and production session management are later
milestones. No real-world detection efficacy or deployed ML is asserted.

Patch 12 extends the console with scoped in-app notifications and analyst incident actions; see [alerting setup and workflow](alerting.md).
