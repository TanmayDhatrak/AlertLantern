# AlertLantern 2.2 API

Use `http://127.0.0.1:8789/api` for the [local lab](OPERATIONS.md). Paths below are relative to this base. Browser requests use an authenticated session and [workspace roles](SECURITY.md). The server selects the workspace. Send a JSON object with `Content-Type: application/json` for POST and PATCH, up to 1 MiB. DELETE needs no body. The API rejects cross-site writes and mismatched Origin headers. Responses disable caching and use JSON except for Markdown reports and the event stream.

## Intake

`POST /ingest` accepts `{"events":[{"source":"windows","host":"LAB","event_id":"4625","idempotency_key":"lab-001"}]}` or `{"csv":"source,host,message\nwindows,LAB,Failed logon"}`. Submit 1–100 events. Provide a message, command, process, event ID or recognized source record, including [Microsoft 365, email and DNS records](ONLINE-LOGS.md).

- Fields include `timestamp`, `source`, `host`, `user`, `action`, `outcome`, `src_ip`, `dst_ip`, `process`, `command`, `message` and `idempotency_key`. Process starts can add `parent_process`, `process_id`, `parent_process_id`, `process_guid` and `parent_process_guid`. A missing timestamp uses the current time. Use ISO 8601 with a zone, Unix seconds or milliseconds.
- Supported inputs include structured Windows and Winlogbeat events, conventional sshd messages, CloudTrail, Zeek and Suricata JSON. Selected ECS paths can be nested or dotted. Windows IDs 4624/4625 infer authentication outcomes and 1/4688 imply process activity. Convert XML, Zeek TSV and unsupported formats first. The [network model](FLOW-MODEL.md) has a separate explicit schema.
- A successful response includes `ingested`, `alerts`, `duplicates` and an `events` array of new IDs, risk scores and severities. Stable keys of up to 200 characters allow retries. The prefix `sample-v1-` is reserved. Redaction and field limits apply. Review sensitive values before submission.

[Collectors](COLLECTOR.md) send `Authorization: Bearer osc_...` for this route only. The lab gateway also checks `OAI-Sites-Authorization: Bearer ...` against the local lab password. Set `SOC_SITE_BEARER` in the collector process for this second credential. Only use tokens and credentials from the same installation.

## Reads

Use `scope=all` (default), `live` or `sample` on overview, events, alerts, cases, coverage and reports. Scope filters lists and totals. Detail routes use the record ID within the authorized workspace.

| GET route | Result |
|---|---|
| `/health` | Version and time, independent of database and model checks |
| `/overview` | Totals, active queue, severity and source counts, hourly activity and eight recent alerts |
| `/events`, `/alerts`, `/cases` | Named array plus `total`, `page` and `limit`. An event search with `q` also returns `ran`: a plain `summary`, the `sql` and its `values` |
| `/tree/{eventId}` | Programs above and below one process start on the same computer, within 24 hours either side and up to 60 programs |
| `/practice`, `/practice/{id}` | `cases` and live `drills`, or one of them. Answers are not included |
| `/rules` | Rules written in this workspace, with their last test result |
| `/incidents`, `/incidents/{alertId}` | Alerts of the last 14 days joined into incidents, or the story around one alert: `summary`, `lines`, `affected`, `unknown`, `checks`, `maybe`, `cases` and `text` |
| `/entities` | People and computers ranked by risk score, each with its `reasons` |
| `/learning` | Alert patterns marked as false positives in the last 90 days, how often, and whether each one lowers the priority of new alerts |
| `/events/{id}`, `/alerts/{id}`, `/cases/{id}` | Event with redacted raw data, alert with evidence, or case with notes, tasks and linked alerts |
| `/graph/{alertId}` | Alerts related to one alert by a shared host, account, source IP or file hash within 72 hours, in the same workspace and sample or live scope. Up to 2 steps, 10 neighbours per alert and 25 alerts. Host and account links take priority when an alert has more than 10 neighbours. Edges list the shared values (`host`, `account`, `source_ip` or `file_hash`) and the time gap. `truncated` and `unexpanded` show where the graph was cut short. Nodes carry no event text |
| `/coverage` | ATT&CK catalog, rules and observed alert counts |
| `/intelligence` | Workspace indicators. Each has a `status`: `active`, `expired` (its expiry passed) or `retired` (missing from a later refresh of its source). Only active entries match new events. |
| `/settings` | Role, engine configuration and retention. Owners also see token metadata and snapshot status |
| `/audit` | Latest 200 entries, integrity status and verification counts |
| `/benchmarks` | Latest 30 evaluations |
| `/report` | Markdown with up to 1,000 alerts and 300 cases |
| `/stream` | Server-sent `revision` values based on the latest audit entry. Refetch when changed and reconnect after closure |

Lists support `q` (first 300 characters), `severity`, `page` (1–100,000) and `limit` (1–100, default 50). Alerts and cases support `status`, with `active` selecting open and investigating records. Events also support `source`, `host`, `user`, `ip`, `action`, `outcome`, `domain`, `country`, inclusive `from` and exclusive `to`. Event search understands [plain questions](SEARCH.md) and fields like `host:LAB`. Each remaining word must appear in the event, without regard to case.

## Investigation and analysis

- `POST /investigate` accepts `{"alert_id":"…","question":"What triggered this?","mode":"evidence"}`. The optional question allows 500 characters. The default evidence summary includes checks, a downloadable packet, techniques, related alerts and up to 50 events within ten minutes either side of the selected event. Viewers can only use this mode. Authors of integrations should inspect the returned `mode`, notice and `route`. `sources` maps each count citation to up to 10 event or alert IDs from the same response. [Model modes](INVESTIGATOR.md) `auto` and `local` only try a local provider. Only `hosted` or legacy `use_llm:true` requests hosted ranking. Failed requests fall back to evidence. The legacy flag can return 409 when unconfigured.
- `PATCH /alerts/{id}` accepts `status` of `open`, `investigating`, `resolved` or `false_positive`. The reply includes `learning`: how many matching alerts were `rejected` or `confirmed`, how many marks are `needed`, and whether this kind of alert is `eligible` for a lower priority.
- `POST /practice` accepts `{"case_id":"invoice","answers":{"verdict":["attack"]}}` and returns a score from 0 to 100, the right answers, missed records and explanations. It stores nothing, so viewers can use it. For a live drill send `{"drill_id":"locked-files","at":120,"actions":[{"do":"isolate","on":"PC-ACC-4","at":95}]}`. The reply holds the records up to second `at`, the time of the `next` one, and a `result` at the end.
- `POST /rules` accepts `{"rule":{"title":"…","source":"windows","action":"process","when":[{"field":"process","op":"endswith","values":["tool.exe"],"all":false}],"except":[],"level":"medium"}}`. `POST /rules/test` takes a `rule` or the `id` of a saved one, with optional `days` (1–30) and `scope`. Testing a saved rule stores the result. `PATCH /rules/{id}` changes the `rule` or sets `enabled`. A rule can be turned on only after its current version was tested, and a changed rule is off again. `DELETE /rules/{id}` removes it. See [rules](RULES.md).
- `POST /cases` requires `title`. Optional fields are `description`, `severity`, `sample`, `alert_id` and `alert_ids` (up to 50, linked all together or not at all). A linked alert determines the scope. Each alert may belong to one case.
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
