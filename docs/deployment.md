# Local deployment and recovery (Patch 13)

Use Docker Engine and Compose v2. This is a loopback-only research deployment,
not a production service. Start from a **new** deployment volume. Set
`POSTGRES_PASSWORD`, `DATABASE_URL` (postgresql://sentinel:ENCODED_PASSWORD@postgres:5432/sentinel),
and two distinct random reader/writer tokens (at least 32 characters) in the
shell or a protected environment file outside version control. URL-encode
special characters in the DSN; never commit secrets. Generate values locally
with `python -c 'import secrets; print(secrets.token_hex(32))'`.

```sh
docker compose -f compose.deploy.yaml up --build -d
docker compose -f compose.deploy.yaml ps
curl http://127.0.0.1:8000/ready
docker compose -f compose.deploy.yaml logs worker
docker compose -f compose.deploy.yaml exec api python -m app.identity create reviewer analyst
```

Migrations complete before API/worker start. The API is bound to host
loopback; PostgreSQL is internal. The two app containers run as a nonroot
user, with a read-only filesystem and no Linux capabilities. The worker
uses its configured bounded lookback and only database credentials.
`/health` reports process liveness; `/ready` returns 503 until the database
and migration ledger match. It does not prove that every table or worker
is healthy. Existing manual-migration deployments can adopt the ledger by
backing up first, stopping writers/workers and running
`cd backend && python -m app.migrate` against the correct database.
The six existing migrations are replay-safe for their expected prior schema;
do not adopt on a manually modified schema without inspecting it.

## Backup and recovery drill

Stop incoming writes/worker for a consistent operational checkpoint.
Export a custom-format backup from the deployment database to a protected
local directory (the archive contains potentially sensitive evidence and
identity digests):

```sh
umask 077
docker compose -f compose.deploy.yaml exec -T postgres pg_dump -U sentinel -d sentinel -Fc > sentinel.backup
docker compose -f compose.deploy.yaml exec -T postgres pg_restore -l < sentinel.backup
```

Verify the archive by restoring to a **new, disposable** database using a
separately authorized database account and a new database name; never
restore over an active database. For example, create `sentinel_restore_test`
only if it does not already exist, then use `pg_restore --exit-on-error
--no-owner --no-privileges -d sentinel_restore_test` with the protected
archive (inside the PostgreSQL container, pass the archive through stdin).
Run the migration checker against that restored database and verify row
counts, incident history, alert acknowledgments and readiness with synthetic
credentials. Preserve the original volume until restoration is independently
verified. Do not run Compose `down -v` on data you intend to keep.

Each migration and ledger insert share one transaction. A session advisory
lock refuses concurrent migrators; checksum mismatch refuses changes;
a failed migration rolls back its own transaction, while earlier committed
migrations remain. Backups, restore drills, retention, secrets rotation,
monitoring and least-privilege database accounts are operator obligations.
The local deployment uses a database-owner account for simplicity. A public
environment needs separate database roles, TLS, infrastructure rate limits
and security review. No availability guarantees are claimed.
