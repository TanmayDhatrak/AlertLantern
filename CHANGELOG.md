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

- Replaced the text baseline, which was trained on 40 authored sentences, with a command model trained on 4,936 public Windows commands. It reads words, word pairs and letter groups. On the same held-out tests it flags 48.0% of attack commands, against 7.7% before, and none of 210 commands from an unseen Windows 10 machine, against 3.8%. It names the wording that raised the score. It reads Windows process commands only and is advisory, so it no longer opens an alert on its own. See the [model card](docs/COMMAND-MODEL.md) for its limits.
- Added a [process tree](docs/PROCESS-TREE.md). Each command shows which program started it and what it started next. A document or web server that starts a command tool raises an alert, while the same command typed by an administrator does not. Adds migration `0005_process_lineage.sql`, which must be applied before deploying. Backups made before this change still restore.
- Added practice cases: five made-up incidents, one of them a false alarm. You investigate, decide and get a score with an explanation for each answer and the records you missed. Nothing is stored.
- The app learns from false-positive decisions. After three matching marks, new alerts with the same finding, computer, account, address, program and command lose up to 15 risk points and say why. They always stay alerts. Critical alerts, multi-stage chains and threat indicator matches keep their priority, and one confirmed alert or a reopened mark ends the effect.
- Event search understands [questions in plain language](docs/SEARCH.md), such as failed logins followed by a success on the same computer, and shows the exact query it ran. Search words are now matched one by one instead of as a single phrase. Use quotes for a phrase. The event list returns `ran` in place of `interpreted`.
- Fixed multi-stage chains that formed from one repeated alert. A technique that belongs to three ATT&CK tactics counted as three stages. A chain now needs three different techniques.
- The browser demo has 6 more synthetic events, 84 in total, that show the same command started by a document and by an administrator.
- Added a [rule workshop](docs/RULES.md). Write a detection rule in the app, test it on up to 30 days of stored events and see what it would have caught, what already had an alert and what was marked as a false alarm. A rule can be turned on only after its current version was tested. Rules can be copied as Sigma.
- Added [incident stories](docs/INCIDENTS.md). Alerts that share a person or computer become one timeline that says how it began, what followed, what was affected and what is not known. Every line opens its record. One click opens a case with all linked alerts.
- Added [risk scores for people and computers](docs/INCIDENTS.md#people-and-computers). Different findings add up over 14 days and count less as they age. Four different small warnings within a week raise one alert.
- Added three live attacks to practice. Records arrive while a clock runs, and your actions change what happens next.
- Added [Microsoft 365, email and DNS logs](docs/ONLINE-LOGS.md): five curated rules and eleven checks, for example for repeated sign-in prompts, imitated sender domains and data hidden in DNS names. All limits are starting points and were tested with made-up records only.
- Cases can link up to 50 alerts at once, and a case description keeps its line breaks.
- Adds migration `0006_online_logs_and_rules.sql`, which must be applied before deploying. Backups now include your rules. Backups made before this change still restore.
- Fixed the optional automatic backups of the local lab. They stopped with “Unexpected backup export” after your rules were added to the backup. Backups downloaded in the app were not affected.
- The browser demo has 45 more synthetic events, 129 in total, with 19 alerts and 9 hosts. They show one incident from an email to a laptop to a cloud account, and small warnings that add up over four days.
- Fixed the sign-in to the local lab. Edge and Chrome were refused with the right password, because the page told them to hide the address that the sign-in check needs.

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
