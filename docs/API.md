# AlertLantern 2.2 API

Use `http://127.0.0.1:8789/api` for the [local lab](OPERATIONS.md). Paths below are relative to this base. Browser requests use an authenticated session and [workspace roles](SECURITY.md). The server selects the workspace. Send a JSON object with `Content-Type: application/json` for POST and PATCH, up to 1 MiB. DELETE needs no body. The API rejects cross-site writes and mismatched Origin headers. Responses disable caching and use JSON except for Markdown reports and the event stream.

## Intake

`POST /ingest` accepts `{"events":[{"source":"windows","host":"LAB","event_id":"4625","idempotency_key":"lab-001"}]}` or `{"csv":"source,host,message\nwindows,LAB,Failed logon"}`. Submit 1–100 events. Provide a message, command, process, event ID or recognized source record.

- Fields include `timestamp`, `source`, `host`, `user`, `action`, `outcome`, `src_ip`, `dst_ip`, `process`, `command`, `message` and `idempotency_key`. A missing timestamp uses the current time. Use ISO 8601 with a zone, Unix seconds or milliseconds.
- Supported inputs include structured Windows and Winlogbeat events, conventional sshd messages, CloudTrail, Zeek and Suricata JSON. Selected ECS paths can be nested or dotted. Windows IDs 4624/4625 infer authentication outcomes and 1/4688 imply process activity. Convert XML, Zeek TSV and unsupported formats first. The [network model](FLOW-MODEL.md) has a separate explicit schema.
- A successful response includes `ingested`, `alerts`, `duplicates` and an `events` array of new IDs, risk scores and severities. Stable keys of up to 200 characters allow retries. The prefix `sample-v1-` is reserved. Redaction and field limits apply. Review sensitive values before submission.

[Collectors](COLLECTOR.md) send `Authorization: Bearer osc_...` for this route only. The lab gateway also checks `OAI-Sites-Authorization: Bearer ...` against the local lab password. Set `SOC_SITE_BEARER` in the collector process for this second credential. Only use tokens and credentials from the same installation.

## Reads

Use `scope=all` (default), `live` or `sample` on overview, events, alerts, cases, coverage and reports. Scope filters lists and totals. Detail routes use the record ID within the authorized workspace.

| GET route | Result |
|---|---|
| `/health` | Version and time, independent of database and model checks |
| `/overview` | Totals, active queue, severity and source counts, hourly activity and eight recent alerts |
| `/events`, `/alerts`, `/cases` | Named array plus `total`, `page`, `limit` and `interpreted` |
| `/events/{id}`, `/alerts/{id}`, `/cases/{id}` | Event with redacted raw data, alert with evidence, or case with notes, tasks and linked alerts |
| `/graph/{alertId}` | Alerts related to one alert by a shared host, account, source IP or file hash within 72 hours, in the same workspace and sample or live scope. Up to 2 steps, 10 neighbours per alert and 25 alerts. Host and account links take priority when an alert has more than 10 neighbours. Edges list the shared values (`host`, `account`, `source_ip` or `file_hash`) and the time gap. `truncated` and `unexpanded` show where the graph was cut short. Nodes carry no event text |
| `/coverage` | ATT&CK catalog, rules and observed alert counts |
| `/intelligence` | Workspace indicators. Each has a `status`: `active`, `expired` (its expiry passed) or `retired` (missing from a later refresh of its source). Only active entries match new events. |
| `/settings` | Role, engine configuration and retention. Owners also see token metadata and snapshot status |
| `/audit` | Latest 200 entries, integrity status and verification counts |
| `/benchmarks` | Latest 30 evaluations |
| `/report` | Markdown with up to 1,000 alerts and 300 cases |
| `/stream` | Server-sent `revision` values based on the latest audit entry. Refetch when changed and reconnect after closure |

Lists support `q` (first 300 characters), `severity`, `page` (1–100,000) and `limit` (1–100, default 50). Alerts and cases support `status`, with `active` selecting open and investigating records. Events also support `source`, `host`, `user`, `ip`, `action`, `outcome`, inclusive `from` and exclusive `to`. Event search recognizes phrases such as `failed logins last 2 hours` and fields like `host:LAB`. Remaining text uses a case-insensitive substring search.

## Investigation and analysis

- `POST /investigate` accepts `{"alert_id":"…","question":"What triggered this?","mode":"evidence"}`. The optional question allows 500 characters. The default evidence summary includes checks, a downloadable packet, techniques, related alerts and up to 50 events within ten minutes either side of the selected event. Viewers can only use this mode. Authors of integrations should inspect the returned `mode`, notice and `route`. `sources` maps each count citation to up to 10 event or alert IDs from the same response. [Model modes](INVESTIGATOR.md) `auto` and `local` only try a local provider. Only `hosted` or legacy `use_llm:true` requests hosted ranking. Failed requests fall back to evidence. The legacy flag can return 409 when unconfigured.
- `PATCH /alerts/{id}` accepts `status` of `open`, `investigating`, `resolved` or `false_positive`.
- `POST /cases` requires `title`. Optional fields are `description`, `severity`, `sample` and `alert_id`. A linked alert determines the scope. Each alert may belong to one case.
- `PATCH /cases/{id}` accepts one or more changes. Set `status` to `open`, `investigating`, `contained` or `closed`. Add a `note` or `task`, send `{"task_id":"…","done":true}`, or link an unassigned `alert_id` of the same scope. Cases hold up to 100 tasks and 100 notes subject to a size limit. Linking moves the alert to investigating. Containment records a decision only.
- `POST /benchmarks` with `{}` runs authored checks. Supply `dataset` and 1–500 labeled `fixtures` for custom tests. Results include confusion counts, precision, recall, F1, accuracy, false positives per 10,000 benign events, engine p95 and outcomes. Optional `pipeline` (`window` by default, or `full`) and `disable` (component names for ablation) apply to that run only. See [evaluation examples](EVALUATION.md#full-pipeline-replay-ablation-and-offline-runs).

## Owner operations

- `POST /samples` with `{}` loads labeled fixtures. `DELETE /samples` removes those events and alerts while preserving cases, notes and tasks.
- `POST /intelligence` accepts `type` (`ip`, `domain` or `hash`), `value` and optional `note`. `DELETE /intelligence/{id}` removes one entry.
- `GET /intelligence/preview` previews the fixed Feodo Tracker IP list on deployments with outbound access. The local lab blocks this request. Review first, then `POST /intelligence/import` with `text` and optional `note`. Submit 1–1,000 lines of indicators, one value or `type,value` per line. Blank lines, comments starting with `#` and the header are ignored. Validation errors reject the batch. The result reports `added` and `duplicates`.
- `POST /intelligence/schedule` with `{"enabled":true}` turns on the daily download of the same feed and runs the first one before replying. `{"enabled":false}` turns it off and keeps the entries. The reply, and `GET /intelligence`, include `feed` with `enabled`, `next_at`, `attempted_at`, `succeeded_at`, `failures` and `error`. A failed download still returns 200 with the reason in `error`.
- `POST /tokens` accepts `{"name":"Windows collector"}` and returns the token once. `DELETE /tokens/{id}` revokes it.
- `GET /backup` exports current data. `GET /backup/latest` retrieves the latest stored snapshot after a checksum check. Both return sensitive JSON. See [limits and recovery](OPERATIONS.md).

## Errors and limits

The API returns `{"error":"…"}` on failure. Common responses include 400 for invalid input, 401 for missing or invalid identity, 403 for forbidden access or origin, 404 for unavailable records, 409 for conflicts or checksum mismatch, 413 for size limits, 415 for incorrect content type, 429 for throttling, 502 for an unavailable or invalid feed, and 503 for storage or configuration errors. A 429 includes `Retry-After` in seconds. See [per-minute limits](SECURITY.md).
