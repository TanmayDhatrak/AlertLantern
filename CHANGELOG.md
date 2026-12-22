# Changelog

## Unreleased

- Renamed the project from OpenSOC-AI to AlertLantern. Existing backups, collector queues and lab data keep working, so the backup format, the lab account and the container volume keep their earlier internal names.
- Added per-account and per-host behaviour baselines: unusual hours, unfamiliar hosts and first-seen processes, with a cold-start minimum and evidence that stays below the alert threshold on its own.
- Added 72-hour multi-stage chains: three alerts sharing a host or account across three ATT&CK tactics add explained chain evidence.
- The investigator reports why each answer used its route and cites the recorded signals, techniques or counts behind each suggested step. It also recognizes behaviour and chain signals.
- Indicators record their source and an optional expiry. Expired entries stop matching. A source refresh retires missing entries, leaves other sources unchanged and refuses a list that would retire more than half of the source's entries unless confirmed. Adds migration `0002_indicator_lifecycle`.
- Added an [independent detection evaluation plan](docs/EVALUATION-PLAN.md) covering data requirements, leakage-safe partitions, interval-based pass rules, minimum sample sizes and engine ablation. No evaluation has been run.
- Built the plan's offline harness: full-pipeline replay with warm-up rows, component ablation, Wilson and cluster-bootstrap intervals, per-family and prevalence-adjusted results, incident-linking metrics, and `scripts/evaluate-offline.mjs` for local runs with a manifest. The benchmark API keeps its default ten-minute pipeline and 500-fixture limit.
- Added a related alert graph to the alert drawer. Numbered, keyboard-accessible nodes match a list that names the shared host or account and the time gap. A history trail returns to earlier alerts, and reopening an alert already in the history goes back to it. Citation counts of one now read in the singular.
- The alert drawer explains in plain words how each answer was produced, and each suggested step links to the stored events or alerts behind its counts. Record IDs never reach a model.
- The indicator watchlist separates active entries from retired or expired ones. Each inactive entry shows when it stopped matching and whether a source refresh retired it.
- Added an account volume baseline. It flags the event that first takes an account's last 60 minutes well above its own busiest 60 minutes in the previous 30 days, once per burst and below the alert threshold on its own.
- Added a host volume baseline. It flags the event that first takes a host's current UTC hour well above its own busiest earlier hour. Hourly counts are kept in a new `host_days` table, so apply migration `0003_host_days.sql` before deploying.
- Fixed the alert search inside a case so results from an earlier search never appear under a newer one, and the activity chart now moves to the next hour while the page stays open.
- The related alert graph also links alerts by source IP and file hash. These links are drawn dashed, give way to host and account links when an alert has more than 10 neighbours, and never change an alert's risk. Loopback and link-local addresses, import hashes and empty files are ignored.
- Lines in the related alert graph curve around alerts they do not connect. A straight line used to run under the current alert and could hide its dashed links.
- Owners can turn on a daily download of the Feodo Tracker list on the Threat intelligence page. It is off by default. A failed, empty, invalid or suddenly shorter list changes nothing and shows why. Adds migration `0004_feed_schedules.sql`, which must be applied before deploying.
- Fixed the Feodo Tracker preview and configured model providers on Cloudflare Workers. Both used a redirect setting that the Workers runtime rejects, so every request failed before it was sent. Redirects are still never followed.
- The browser demo loads 34 more synthetic events that show an unusually busy host and alerts linked only by an address or a file. The shared sample set in the lab still has 44 events.

## Community launch

- Published the original dashboard and detection engine with a browser-only sample database and a persistent loopback lab.
- Added a contributor guide, issue forms, review checklist and automated verification for the app, browser bundle, collector and recovery tools.
- Expanded the queue and restore checks to cover interrupted writes, duplicate records and failed restores.
- Verified Docker startup, sign-in, queued synthetic delivery, replay, restart and offline restore on Ubuntu. Test the collector and operations tools on Python 3.11 and 3.13.
- Restricted the local collector to known IPv4 and IPv6 loopback peers with a valid token. Replaced the deprecated test client with in-process HTTPX tests.
- Added a warning when local lab snapshots reach 512 MiB. The lab retains every snapshot.

## 2.2.0 · December 2026
- Tested four network flow strategies across nine held-out attack families. The deployed classifier remains advisory.
- Verified recovery and queue replay after an excessive retry delay. Fixed snapshot lookup when the upload finishes after midnight UTC.
- Scoped the dashboard to sample or live events, added chart drill-downs, server-sent updates and paginated search.
- Added case checklists, multiple linked alerts, related evidence timelines, interactive analyst questions and review-only model routing.
- Added team role enforcement, per-actor request limits, audit signatures, backup export and restoration tools, validated indicator imports and a containerized lab option.
- Collector retries now honour the server's `Retry-After` delay for HTTP 429 and 503, stop safely when the delay exceeds 60 seconds, and keep the existing backoff for missing or malformed headers.

## 2.1.0 · December 2026
- Added offline Windows validation, reviewed file checks and a persistent collector retry queue. No new service starts automatically.
- Separated sample context from live evidence and exposed held-out network results under Reports & evaluation.

- Added sequence-aware evaluation, indicator fixtures, MITRE mapping metrics and an advisory UNSW-NB15 network-flow classifier.
- Integrated 19 curated detection rules, structured event adapters and stricter identity matching in related login events.


## 2.0.0 — 2026-10-28
- Implemented private authenticated SOC dashboard and durable user-scoped records.
- Added normalized intake, JSON/JSONL/CSV import, redaction, replay protection, event evidence, and alert triage.
- Added 10 curated rules, synthetic-trained text baseline, fixed-count anomaly signals, temporal login correlation, and managed indicator matching.
- Synced official MITRE metadata and corrected retired log-tampering technique IDs.
- Added evidence review, configured hosted-model adapter, linked investigations, notes, audit, exports, and functional evaluation history.
- Added lightweight Python/FastAPI collector, Windows read-only export utility, automated tests, operator documentation, and durable project-memory files.
- Adapted the proposed PostgreSQL/Redis infrastructure to the available private Worker/D1 hosting runtime, with explicit capability and accuracy limitations.
