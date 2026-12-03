# Architecture

## Target system (planned)
React dashboard -> FastAPI service -> PostgreSQL event store -> asynchronous analysis worker -> incident store -> dashboard.

Patch 01 implements only the API health and event validation boundary. Future modules will include authentication, ingestion, feature extraction, anomaly scoring, explanations, incident review and reporting.

## Security requirements
Default local binding; no outbound scanning or automated remediation. Require authenticated ingestion and role-based access before deployment. Minimize personal data, enforce retention, audit access and redact sensitive fields. Treat all imported logs as untrusted. Human review is required for incident decisions.

## Research evaluation
Compare transparent heuristics against Isolation Forest on authorized labeled or synthetic datasets. Separate training and test data by time; report precision, recall, F1, false-positive rate and latency. Do not claim real-world efficacy from synthetic data alone.
