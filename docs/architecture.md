# Architecture

## Target system (planned)
Browser dashboard -> FastAPI service -> PostgreSQL event store -> asynchronous analysis worker -> incident store -> dashboard.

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


## Patch 06 offline evaluation boundary

```mermaid
flowchart TD
    H[Historical synthetic logins] --> F[History-based features]
    T[Routine training windows] --> F
    C[Routine calibration windows] --> F
    E[Held-out labeled windows] --> F
    F --> M[Isolation Forest fit and scoring]
    H --> B[Statistical baseline]
    E --> B
    M --> R[Confusion counts and metrics]
    B --> R
```

The feature transform uses historical login counts only; the estimator is fitted
on training windows only and its threshold is derived from calibration windows
only. Test labels are used exclusively for scoring metrics. Both methods receive
the same test windows; the offline report is not an API response. No live event
data, persisted model, credentials, network requests or remediation enter this path.

## Patch 07 passive URL triage

Reader authorization -> bounded URL syntax validation -> offline lexical
signals -> capped score and explanatory response. No URL is fetched, resolved
or persisted by this endpoint; named identity authentication may still query
the identity store. The analyzer only uses Python's standard library.
The endpoint accepts URLs in a POST body, not a query string, and does not
return the original URL. Do not submit URLs with real credentials or sensitive
tokens. External infrastructure logging is outside the analyzer's control.

## Patch 08 log ingestion and normalization

```mermaid
flowchart TD
    W[Writer authorization] --> V[Bounded batch validation]
    V --> N[Source adapter and UTC normalization]
    N --> T[Single PostgreSQL transaction]
    T --> E[Canonical events]
    T --> A[Per-event audit rows]
```

All records must normalize successfully before storage begins. Insertion and
auditing share a transaction; failure rolls back the complete batch. Existing
single-event endpoints keep their schema and legacy rows have nullable
source-format and occurrence-time metadata. Login analytics still use
ingestion order, not source timestamps. No raw log payload is persisted.

## Patch 09 local monitoring console

```mermaid
flowchart TD
    B[Local browser console] --> H[Same-origin bearer requests]
    H --> E[Event sample API]
    H --> A[Anomaly API]
    H --> P[Offline URL triage API]
    E --> D[PostgreSQL and audit]
    A --> D
```

The data-free shell uses dependency-free ES modules and existing reader
authorization. The token remains in page memory; clear/logout and page
navigation invalidate pending requests and clear data. Browser rendering
uses text nodes, and the static assets have a restrictive CSP. The panels
show separate bounded samples, not a live or consistent historical snapshot.
See [dashboard design](dashboard.md).

## Patch 10 historical report

```mermaid
flowchart TD
    R[Reader authorization] --> V[UTC time window]
    V --> Q[Bounded PostgreSQL read]
    Q --> A[Transactional analysis audit]
    Q --> S[Complete event snapshot]
    S --> H[Hourly and action counts]
    S --> I[Failed-login review candidates]
    H --> O[Typed JSON report]
    I --> O
```

The ingestion-time window is half-open and capped at 168 hours and 10,000 events.
The same bounded event snapshot powers counts and fixed quarter-hour failure
burst candidates. Oversized windows are refused. Candidate evidence IDs and
rankings are bounded, with explicit truncation metadata. Reports are local,
on-demand and not persisted or automated alerts. See [report contract](threat-report.md).

## Patch 11 incident review

```mermaid
flowchart TD
    A[Named analyst] --> V[Canonical closed UTC bucket]
    V --> E[Bounded stored evidence query]
    E --> T[Unique incident key and immutable evidence snapshot]
    A --> L[Version check and row lock]
    L --> S[Allowed review transition]
    T --> H[Transactional incident audit]
    S --> H
    R[Reader or analyst] --> Q[Bounded list, detail, history]
    Q --> H
```

Named analyst identities inherit read scope and add incident write scope;
collectors retain event ingestion only. Incident state and successful access
audits share PostgreSQL transactions. Evidence IDs are snapshot references,
not a claim that the original events will be retained indefinitely. See
[incident review contract](incident-review.md) for the lifecycle and limitations.

## Patch 12 automated review alert workflow

```mermaid
flowchart TD
    W[Local polling worker] --> Q[Bounded closed UTC bucket query]
    Q --> C[Threshold-based candidates]
    C --> N[Deduplicated persistent alert feed]
    B[Reader or analyst dashboard] --> F[Scoped polling API]
    F --> N
    A[Named analyst] --> M[Transactional acknowledgment or incident registration]
    M --> N
    M --> I[Versioned incident lifecycle]
```

The worker does not create incidents or send network notifications. It
persists local review alerts independent of analyst decisions; the dashboard
polls the feed with memory-only credentials. Analyst-only actions retain
server-side authorization and existing evidence and version checks.
See [alerting contract](alerting.md).

## Patches 13–15 deployment and research release

Containerized API and worker share an internal PostgreSQL service; a
one-shot migrator verifies checksummed transactional history before startup.
Readiness checks ledger compatibility. HTTP body limits precede parsing
and validation failures avoid echoing raw values. The separate offline
multi-seed research runner generates reproducible descriptive comparisons.
The final lifecycle test connects actual ingestion, scanning, alert
acknowledgment and incident review using synthetic fixtures. See
[deployment](deployment.md), [security review](security-review.md) and
[research report](research-report.md).
