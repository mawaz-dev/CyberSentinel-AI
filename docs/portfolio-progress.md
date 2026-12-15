# Portfolio progress
Project 01/20: CyberSentinel-AI

- Patch 01: API foundation (main).
- Patch 02: PostgreSQL persistence, migration, local compose and tests (merged in PR #1).
- Patch 03: scoped service bearer credentials, fail-closed configuration and authorization regression tests (merged in PR #2).
- Patch 04: named service identities, revocation and transactional event access auditing (merged in PR #3).
- Patch 05: explainable statistical login anomaly baseline and authenticated analytics endpoint (merged in PR #4).
- Patch 06: offline synthetic evaluation of the statistical baseline versus Isolation Forest; separate training/calibration/test cohorts and metrics (merged in PR #5).
- Patch 07: offline reader-authorized phishing URL triage with bounded parsing, explainable indicators and regression tests (merged in PR #6).
- Patch 08: writer-authorized batch log ingestion, strict source adapters, UTC normalization and atomic PostgreSQL event/audit persistence.
- Patch 09: same-origin reader monitoring dashboard, event sample metrics and filtering, anomaly findings and offline URL triage; Python and Node regression tests.
- Patch 10: bounded historical threat report with UTC hourly aggregates and action counts, explainable login-failure burst candidates with evidence IDs, reader access and transactional audit.
- Patch 11: persistent evidence-backed incidents, named analyst scope, deduplicated registration, versioned review transitions and transactional audit history.
- Patch 12: configurable closed-bucket alert worker, persistent deduplicated in-app alerts, analyst acknowledgment and dashboard incident controls with scoped polling.
- Patch 13: container deployment, checksummed transactional migrations, readiness checks and documented recovery drill.
- Patch 14: bounded request parsing, privacy-preserving validation responses, security boundary review and reproducible multi-seed offline evaluation.
- Patch 15: v1.0.0 prototype, full synthetic lifecycle integration test, reproducible benchmark artifact, research report and demonstration guide.
- Project 01/20: local research prototype implementation complete; external notification delivery, operational data validation and production certification are outside this release.

A model is fitted only in the offline benchmark. No deployed model, real-world detection efficacy or production security capability is claimed.
