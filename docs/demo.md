# Reproduce the v1.0 research demonstration

Use an isolated local development database, synthetic identities and events
only. Follow [deployment](deployment.md) to start the API, database and
alert worker, and provision an analyst token. Open
`http://127.0.0.1:8000/dashboard`.

1. With the writer token, submit six failed login events for a synthetic
   actor within the same UTC quarter-hour. Example:
   ```sh
   for i in 1 2 3 4 5 6; do
     curl --fail -X POST http://127.0.0.1:8000/api/v1/events \
       -H "Authorization: Bearer ${SENTINEL_WRITER_TOKEN}" \
       -H "Content-Type: application/json" \
       -d '{"actor":"synthetic-demo","action":"login","outcome":"failure"}'
   done
   ```
2. When that quarter-hour closes, the worker processes it in its next scan.
   Use threshold 5 and a lookback covering the bucket. The read-only dashboard
   displays the alert, failure count and evidence IDs. Refresh after the
   worker scan. If the operation straddles a bucket boundary, repeat within
   one full bucket using another synthetic actor.
3. Connect with the named analyst token and select Register incident.
   Inspect its initial open state and evidence, then acknowledge the alert.
   The incident remains open; acknowledgment does not resolve it.
4. Select Investigate, then Resolve to demonstrate the controlled lifecycle.
   History shows principals, reasons, timestamps and versions. Clear the
   session. Do not use actual user credentials or incident data in a demo.
5. To reproduce the deterministic lifecycle without waiting for a clock
   boundary, run the dedicated CI integration test against a migrated
   disposable test database:
   `cd backend && TEST_DATABASE_URL=... python -m pytest tests/test_release_scenario.py -q`.
   It seeds data using the writer API, moves only its own synthetic fixtures
   to a closed bucket, executes the real worker, and checks history and revocation.
6. Run the offline multi-seed report following [research report](research-report.md).

This guide is a demonstration recipe, not a recording or claim that the
application has been operated against real security incidents.
