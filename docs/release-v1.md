# CyberSentinel-AI v1.0.0 — Research prototype

This release candidate comprises the fifteen planned portfolio patches:
typed API, PostgreSQL and auditing, scoped identities, explainable anomaly
analysis, synthetic ML benchmark, passive URL triage, batch log ingestion,
monitoring dashboard, historical threat report, persistent incidents,
local automated alert feed, container deployment and recovery, request
hardening and multi-seed evaluation, and final integration and research
documentation.

## Acceptance checks

- Backend unit and PostgreSQL integration tests, including a synthetic
  ingestion-to-alert-to-incident lifecycle and credential revocation.
- Dashboard Node regression tests and syntax checks.
- Container build, local readiness, event persistence across API restart,
  and disposable database restore drill in CI.
- Reproducible five-seed benchmark artifact and [research report](research-report.md).
- [Deployment](deployment.md), [demo](demo.md), and [security boundary](security-review.md).

Consult the actual GitHub Actions run for the release commit to verify
results; the existence of this document alone does not establish passing
tests. No independent penetration test, real-world model evaluation,
production deployment, external notification delivery or certification is
claimed. The prototype's FYP scope is complete when the release changes
are merged following successful CI.
