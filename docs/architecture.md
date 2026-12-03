# Architecture

## Target system (planned)
React dashboard -> FastAPI service -> PostgreSQL event store -> asynchronous analysis worker -> incident store -> dashboard.

Patch 02 adds optional PostgreSQL persistence behind a storage module. Each operation uses a short-lived transaction and parameterized SQL; the database enforces field constraints. Local compose binds PostgreSQL to loopback. The API remains unauthenticated and must not be publicly exposed. Future modules will include authentication, ingestion, feature extraction, anomaly scoring, explanations, incident review and reporting.

## Security requirements
Default local binding; no outbound scanning or automated remediation. Require authenticated ingestion and role-based access before deployment. Minimize personal data, enforce retention, audit access and redact sensitive fields. Treat all imported logs as untrusted. Human review is required for incident decisions.

## Research evaluation
Compare transparent heuristics against Isolation Forest on authorized labeled or synthetic datasets. Separate training and test data by time; report precision, recall, F1, false-positive rate and latency. Do not claim real-world efficacy from synthetic data alone.
