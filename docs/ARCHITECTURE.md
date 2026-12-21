# OpenSOC-AI 2.2 architecture

## Runtime

The [local lab](OPERATIONS.md) authenticates browser requests on loopback and supplies a fixed owner identity to the Vinext React application. An independent deployment requires a trusted gateway that supplies the authenticated user's stable ID. The Worker routes `/api` requests to the server modules in `lib/server`. They resolve workspace membership, enforce role permissions and apply per-actor limits before reading or changing data. By default each identity owns an isolated workspace. An optional server-side role map assigns members to one owner's workspace. [Security controls](SECURITY.md) describe both boundaries.

The Worker uses D1 for records and R2 for snapshots. The local lab runs both through Miniflare. Intake runs synchronously in bounded batches. The optional [Python collector](COLLECTOR.md) can queue reviewed events on a workstation and forward them in batches. Start with the built-in samples. The collector runs separately and stays optional.

## Detection and review

1. **Normalization and rules.** Intake redacts common secrets, normalizes supported fields, then evaluates 19 curated rules. The supported Sigma subset combines fields with AND and array values with OR unless `all` is set. It supports product and category constraints, equality, `*` wildcards, `contains`, `startswith` and `endswith`. Supported conditions are `selection`, `selection or selection_alt` and `selection and not filter`. Unsupported syntax raises an error. Explicit network sensor alerts can also supply evidence.
2. **Statistical signals.** A multinomial Naive Bayes baseline trained on 40 synthetic sentences requires at least three recognized tokens and a score of 0.97 or higher. The advisory [numeric classifier](FLOW-MODEL.md) only scores complete, explicitly marked UNSW-NB15 flows. Its score alone cannot generate an alert. See [validation limits](VALIDATION.md).
3. **Correlation.** A ten-minute window groups failures on the same host by account or source IP, counting each group separately. Three failures add low-severity evidence and five trigger correlation. A subsequent success raises severity. Other signals cover failures across accounts, a changed sign-in origin and a rule-matched process after suspicious access. Missing identifiers never link records. Each batch uses up to 2,500 stored authentication records plus earlier batch events. Future events and the other sample/live scope are excluded. Late arrivals leave existing findings unchanged.
4. **Behaviour baselines.** Each event is compared with the same account's and host's own history from the previous 30 days in the same sample or live scope. A baseline needs at least 20 events over three distinct UTC days. Below that, no baseline evidence is produced. Signals cover activity at an hour with no comparable account activity within one hour either side, an account on a host it has not used, and a process name not seen on that host. Each scores 35–40, below the alert threshold, so a deviation alone never opens an alert. Intake reads up to 1,000 stored rows per group of 40 accounts or hosts. Data volume baselines are not implemented.
5. **Multi-stage chains.** An alert-producing event is linked to earlier alerts from the previous 72 hours that share its host or account in the same scope. Three related alerts covering three or more ATT&CK tactics add chain evidence scoring 80. The evidence lists each linked alert with its shared host or account. Behaviour context alone never joins a chain. Intake reads up to 500 prior alerts per group of 40 hosts or accounts. Shared entities suggest but do not prove one incident.
6. **Intelligence.** IP matches use normalized endpoint fields. Domains and hashes match whole tokens. The owner can review and import values, including a preview from a fixed Feodo Tracker URL when the deployment permits outbound requests. Workspace indicators apply to future live intake only. ATT&CK mappings use the bundled STIX-derived catalog.
7. **Investigation.** The selected event and the nearest same-host activity in its scope form a timeline of up to 50 events within ten minutes on either side. The [investigator](INVESTIGATOR.md) answers a question from this evidence and suggests review steps. An optional model can prioritize one suggested step. The analyst decides how to handle each alert.

Risk uses the strongest evidence score plus three points if multiple engine labels agree, capped at 99. Scores below 30 are informational. Low starts at 30, medium at 55, high at 75 and critical at 90. Scores of 55 or higher generate an alert. This ranking gives review priority and does not estimate the probability of a compromise.

## Storage and consistency

Seven workspace tables hold events, alerts, cases, indicators, API tokens, audit entries and benchmarks. An eighth table, `request_windows`, stores per-minute counters. D1 enforces uniqueness for `(owner,idempotency)` and `(owner,event_id)`. Without a stable event key, repeated submissions create distinct records.

Intake sorts events by timestamp and commits event, alert and audit changes in a D1 batch. Case updates check the saved modification time and require newly linked alerts to be unassigned. A conflict rolls back the batch. Pre-2.2 cases derive sample status from linked events, defaulting to live if none remain. Sample cleanup preserves the sample classification of linked cases.

Signed audit records can identify edits to individual entries. Reads are only selectively audited. The first eligible write on an active UTC day attempts an R2 snapshot. [Deployment and recovery](DEPLOYMENT.md) describe failure handling, export limits and optional retention.

## Dashboard

Overview charts lead to filtered event and alert lists. Cases group related alerts, notes and tasks. Scope controls apply to lists, coverage and reports. Event search turns known fields and time phrases into parameterized SQL. The visible dashboard opens a server-sent event stream that checks the latest audit ID every four seconds for about 40 seconds, then reconnects. A changed revision triggers a refresh. A 30-second polling fallback covers unavailable or stale streams.

## References

The [Sigma specification](https://sigmahq.io/sigma-specification/specification/sigma-rules-specification.html) describes the full rule format. The [MITRE STIX repository](https://github.com/mitre-attack/attack-stix-data) supplies the ATT&CK data. The bundled catalog records the source, retrieval time and upstream SHA-256 digest. See [MITRE data documentation](https://attack.mitre.org/resources/attack-data-and-tools/) for conventions. Windows log clearing maps to T1685.005 and cloud-log modification to T1685.002.
