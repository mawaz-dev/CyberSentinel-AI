# Passive URL phishing-risk triage

## API contract

POST /api/v1/analytics/phishing-url (reader bearer credential).
JSON body: an object containing a string field named url.
A successful response contains score (integer 0–100), risk, signals
(code, points, explanation), method and disclaimer. A malformed or unsupported
URL returns 422; credentials retain the existing 401/403/503 behavior.

The URL is bounded to 2,048 characters. Absolute HTTP(S) URLs with DNS names
or IP literals are accepted. Whitespace, control characters, backslashes,
percent-encoded destination hosts, invalid ports and malformed DNS labels
are rejected. IPv6 destinations require brackets and no zone identifier.
Python's built-in IDNA codec is used for DNS syntax checks, not to emulate
every browser's URL parser or detect homographs.

## Transparent rules

| Indicator | Points |
| --- | ---: |
| Plain HTTP | 15 |
| User information in authority | 35 |
| Literal IP address | 25 |
| All-numeric address-like host spelling | 25 |
| Internationalized host | 15 |
| Five or more DNS labels | 10 |
| Host at least 60 characters | 10 |
| Non-default port | 10 |
| URL at least 150 characters | 10 |

IP literal and numeric host are mutually exclusive. Scores are additive,
capped at 100. Low: 0–24, medium: 25–54, high: 55–100.
Weights and cutoffs are design choices, not calibrated probabilities.

## Safety and limitations

No DNS, HTTP client, page rendering, redirects, reputation database, model
training or external service is involved. The analyzer does not retain URLs,
write event records or echo a valid submitted URL; malformed URL strings
produce generic error text. Framework-level schema validation and external
server/proxy telemetry are not a privacy guarantee, so never submit URLs
containing real credentials or confidential tokens. Named identity authentication
may access its existing database. This is a triage tool for defensive review,
not a blocking policy or proof of maliciousness. Legitimate services can
trigger any of the indicators, and phishing can use ordinary HTTPS names.
Unicode confusables, public suffix ownership, redirects and page content are
not evaluated. The test fixtures use reserved domains and documentation
addresses; no real sites are contacted. No accuracy claims are made.

## Verification

From backend/ install requirements-evaluation.txt for the full test suite,
then run python -m pytest -q. Tests cover ordinary and suspicious syntax,
invalid inputs, score explanations, authentication, privacy of response and
offline behavior.
