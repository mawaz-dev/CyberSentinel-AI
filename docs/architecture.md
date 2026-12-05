# Architecture

## Target system (planned)
React dashboard -> FastAPI service -> PostgreSQL event store -> asynchronous analysis worker -> incident store -> dashboard.

Patch 02 adds optional PostgreSQL persistence behind a storage module. Each operation uses a short-lived transaction and parameterized SQL; the database enforces field constraints. Local compose binds PostgreSQL to loopback. Patch 03 adds independent reader/writer service bearer credentials to persisted event endpoints; health and nonpersistent validation remain public. The API must not be publicly exposed. Future modules will include authentication, ingestion, feature extraction, anomaly scoring, explanations, incident review and reporting.

## Security requirements
Default local binding; no outbound scanning or automated remediation. Require authenticated ingestion and role-based access before deployment. Minimize personal data, enforce retention, audit access and redact sensitive fields. Treat all imported logs as untrusted. Human review is required for incident decisions.

## Research evaluation
Compare transparent heuristics against Isolation Forest on authorized labeled or synthetic datasets. Separate training and test data by time; report precision, recall, F1, false-positive rate and latency. Do not claim real-world efficacy from synthetic data alone.

Access control is fail-closed on missing or shared credentials. Service tokens are environment-managed; user identity, TLS termination, rate limiting and audit trails remain future work.

## Patch 04 identity boundary
Named service identities are provisioned offline, hold exactly one role, and are checked against stored token digests on every request. Revocation disables subsequent authorization. Existing environment credentials are retained for compatibility. A successful event read/write and its audit record share a database transaction, so an audit failure prevents the operation from succeeding. Audit data is not immutable against database administrators. Human accounts, rate limits, session management and rejected-request auditing remain out of scope.

## Patch 05 statistical analysis
Reader authorization -> bounded login query (older baseline and latest evaluation cohort are disjoint) -> smoothed per-actor or pooled failure rates -> corrected upper-tail test -> evidence-ranked findings. No raw secrets are read; successful sample access is audited. Findings are computed on demand, not persisted or used for automatic blocking. This statistical baseline supports later comparison with a separately evaluated ML model.
