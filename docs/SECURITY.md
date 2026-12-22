# Security model and operations

## Identity and permissions

The [local lab](OPERATIONS.md) runs a password-protected gateway on loopback. The Worker trusts its gateway to authenticate users and sanitize identity headers. Never expose the Worker directly to untrusted clients. The server uses the stable user ID for ownership. Email is display data. Development mock identity belongs on loopback only.

Without `SOC_TEAM_JSON` each authenticated user owns an isolated workspace. The optional server-side map accepts stable IDs, for example `{"owner":"owner-id","analysts":["analyst-id"],"viewers":["viewer-id"]}`. Members share the configured owner's data. The map alone grants no gateway access. Unlisted users are denied, and malformed or duplicate memberships cause a configuration error. Review gateway permissions separately before changing membership. Removing a user from a team does not erase records or exports.

| Role | Access |
|---|---|
| Viewer | Read workspace data, including event details, cases, reports, audit entries and indicators. Request evidence-only investigations |
| Analyst | Viewer access plus event intake, case and alert edits, benchmarks and optional model requests |
| Owner | Analyst access plus samples, collector tokens, indicator administration, feed previews and schedules, and backup downloads |
| Collector token | Submit events to `POST /api/ingest` only |

## Requests and sensitive data

POST and PATCH require JSON objects. Cross-site mutations and mismatched Origin headers are rejected. SQL uses bound values. Log text renders as text. Imports and field lengths are bounded. Common credential fields and assignments are redacted, but identifiers and secrets can still survive. Review data before transmission. Keep logs, local databases, models, secrets and snapshots outside source archives.

Authenticated requests use atomic D1 counters per workspace, actor, operation class and fixed minute. Limits are 360 ordinary reads, 180 ingestion requests, 120 other writes, 10 benchmark runs, five backup requests and five feed previews or schedule changes. Model requests also consume a separate ten-per-minute allowance. A 429 supplies `Retry-After`. These limits apply after authentication and cannot absorb arbitrary upstream traffic.

The [collector](COLLECTOR.md) uses separate credentials for local forwarding, gateway access and application intake. The API stores SHA-256 hashes of revocable, high-entropy intake tokens and returns each secret once. The collector refuses authorization redirects and requires HTTPS outside loopback. Windows export is opt-in. The file outbox is plaintext and needs a private, protected location.

## External requests

The [investigator](INVESTIGATOR.md) defaults to evidence only. Hosted inference requires server configuration and explicit selection. The model receives a predefined question topic, sample flag, risk, approved signal titles, catalog technique IDs, aggregate counts and application-defined checks. The packet excludes question text, raw events, commands, messages, identities, addresses and notes. Treat the remaining context as sensitive. Only a valid check index can affect the order of suggestions. No response action is executed.

On a deployment with outbound traffic enabled, the owner may preview, or turn on a daily download of, [Feodo Tracker](https://feodotracker.abuse.ch/downloads/ipblocklist.txt) using a fixed URL without forwarding workspace data. The service rejects redirects and malformed, empty or oversized responses. Review relevance, freshness and potential false positives before importing. A valid format does not establish trust. Daily downloads skip that review, so turn them on only if you accept this provider's entries as they are. They are off by default, contact only this address and cannot retire more than half of the active list.

## Audit, backup and retention

The lab generates its own audit key. For an independent deployment, set `SOC_AUDIT_KEY` as a strong server secret before accepting writes. The API uses HMAC-SHA-256 over each entry's ID, owner, timestamp, pseudonymous actor, action and detail. The audit view checks the latest 200 entries. Legacy rows without actor or signature are historical unsigned records. With signing enabled, actor-bearing unsigned rows fail verification. If the key is absent, new entries are unsigned and signed entries cannot be verified. A configured key shorter than 32 characters causes a configuration error.

Individual signatures cannot establish completeness, detect every deletion or protect against compromise of the signing key. Read coverage is partial. Preserve evidence and coordinate key changes carefully because the verifier uses one current key. A key change invalidates previous signatures under that verifier.

[Backups and recovery](DEPLOYMENT.md) have size and activity limits. Exported JSON contains sensitive records in plaintext. Restrict access and preserve a separate encrypted copy. Automatic event deletion defaults off. Even when enabled, it excludes sample events, alert evidence, cases and audit records. Sample deletion leaves cases and prior snapshots intact. There is no general account purge.

## Incident response and scope

Stop affected collectors, revoke compromised tokens in Settings and rotate affected provider credentials through hosting controls. Preserve independent copies of relevant exports and platform logs. Review audit warnings, case timelines and source systems before containment. Verify remediation independently of any status change.

This project has bounded synchronous intake, static membership and limited recovery tooling. External security certification, an independent penetration test, enterprise identity lifecycle management and high-volume failover have not been established.
