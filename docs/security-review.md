# Patch 14 — Security boundary review

The local research API applies a byte budget before JSON parsing, including
streamed/chunked bodies: 64 KiB for ordinary routes, 6 MiB for batch ingestion
(to accommodate escaped Unicode within the existing per-record bounds).
Oversized bodies return 413 and malformed/mismatched Content-Length returns
400. Model validation rejects invalid fields with a generic 422 result
rather than reflecting raw credentials or attacker-controlled keys. The
existing explicitly sanitized domain errors remain. HTTP responses use
no-store, nosniff and no-referrer headers.

Existing server-side reader, writer and analyst authorization remains the
authority. Database statements use parameters and bounded queries; audit
writes share transactions with reviewed operations. URL triage is passive.
The console keeps credentials in memory and renders data via text nodes.
These controls are defense in depth, not proof against every vulnerability.
Body limits are per request; concurrent clients still consume memory and a
slow sender can occupy resources. Enforce connection and rate limits, TLS,
separate database roles, credential rotation, backups and log retention
before deployment outside a local lab. There has been no independent
penetration test or third-party security certification.
