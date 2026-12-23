# Reviewed Windows intake and collector retry queue

## Offline checks

Use Python 3.11 or later. The Windows check-only path uses the standard library, prints counts and does not require a SOC token. With permission to read the selected channel, run this command from the project root.

```powershell
.\collector\export-windows.ps1 -CheckOnly -LogName Security -MaxEvents 100
```

The script selects Security IDs 4624, 4625, 4688, 1102, 4697, 4728, 4732 and 4756 during the last 24 hours. It pipes selected fields into a local Python validator. It does not write a JSONL file, contact a service or start a background job. Where Security access is unavailable, a separately authorized `-LogName System -CheckOnly` run can validate the local data path. For process starts (4688) it includes the parent program and process numbers, which the [process tree](PROCESS-TREE.md) uses. System entries do not establish coverage for Security events. There is no automatic fallback or privilege escalation.

**Use `-CheckOnly` for a local test.** Without that switch the Security exporter creates an unredacted file. Choose a new file in a private directory outside the source repository. Review the exported command lines, account names, IP addresses, hostnames and any other identifying values before considering transmission. Redaction covers common credential fields and patterns and can miss other sensitive values.

For file review and forwarding, install the pinned dependencies in a dedicated virtual environment and run from the project root.

```powershell
python -m venv collector\.venv
collector\.venv\Scripts\python.exe -m pip install -r collector\requirements-lock.txt
collector\.venv\Scripts\python.exe collector\app.py .\reviewed.jsonl --check
```

The checker rejects an invalid input before sending or enqueueing any of it. Files must contain UTF-8 JSON objects, one per line, each with a message, command or event ID. Use ISO 8601 timestamps with a time zone. Limits are 16 MiB per file, 10,000 events, 64 KiB per prepared event, 100 fields per object and eight levels of nesting. Raw Microsoft 365, email and DNS exports often have none of the three, so [import them in the app](ONLINE-LOGS.md#limits) instead. Source keys must be unique within a file and at most 200 bytes. When absent, keys are generated from the line number and original line. Retrying the same unchanged file preserves those keys even after moving the file. Independent exports should use stable source keys, as the Windows exporter does.

## Deferred delivery

Use the commands below only with a file approved for delivery. Configure the process environment privately. For the [loopback lab](OPERATIONS.md), set `SOC_URL` to `http://127.0.0.1:8789`, `SOC_INGEST_TOKEN` to a token issued by that lab and `SOC_SITE_BEARER` to its lab password. An independently hosted origin requires HTTPS and separate credentials. Never put credentials into project files. Loopback development allows HTTP. The collector refuses redirects.

```powershell
$queue = Join-Path $env:LOCALAPPDATA 'alertlantern-reviewed.sqlite'
collector\.venv\Scripts\python.exe collector\app.py .\reviewed.jsonl --queue $queue
collector\.venv\Scripts\python.exe collector\app.py --queue $queue --status
```

Adding a file queues the reviewed events without transmitting them. Status requires no secrets. Store the SQLite file on a private, protected disk. It contains redacted event data in plaintext. No bearer credentials are stored. Pending batches are bound to the configured destination and ingestion token by a digest. If the token changes, review and requeue the original records in a new file after verifying ownership. Do not edit the queue.

The following command **transmits queued records**. A bare positional file argument without `--queue` or `--check` also transmits immediately for compatibility. That direct path has no queue. If it stops partway, earlier batches have already been delivered. Rerun the same unchanged file so the stable keys are reported as duplicates, or use the queue instead.

```powershell
collector\.venv\Scripts\python.exe collector\app.py --queue $queue --flush
```

The queue stores up to 100 MiB of payloads. Events are ordered by time within each file, then delivered in file submission order, at most 25 events and 1 MB per batch and 100 batches per flush. An identical pending batch is skipped. A batch stays queued until the server acknowledges every row as stored or duplicated. A crash after remote commit can lead to a second request using the same keys, so the server must retain its deduplication records. A damaged batch or failed delivery stops the flush without skipping ahead. A failed send or invalid acknowledgment adds one to `failed_attempts`. Check `pending` and `failed_attempts`, then repeat the flush as needed. No unattended sender is installed. For bounded, paced delivery from a queue, use `ops/drain.py` as described in [local operations](OPERATIONS.md).

### Retry timing

Each delivery call makes at most three attempts for one batch.

- Network failures and HTTP 429, 502, 503 or 504 responses wait 1 second, then 2 seconds.
- For 429 and 503 the collector honours a `Retry-After` header given as whole seconds, including zero-padded values, or as an HTTP date with a time zone. It never retries earlier than that delay or faster than the 1 and 2 second backoff. Other statuses ignore the header.
- A missing or malformed header uses the 1 and 2 second backoff.
- A delay above 60 seconds, the length of the site's rate-limit window, stops immediately without a retry. The flush or drain run ends, the batch stays at the front of the queue and `failed_attempts` increases. Later batches are not attempted. Repeat the run after the requested time. The direct file path and the loopback service have no queue. They report the error, and nothing from the failed batch is acknowledged.
- A response that is still retryable after the third attempt fails with its HTTP status.

One batch can wait up to 120 seconds between attempts, plus up to 20 seconds per request, before failing. `app.py` prints the reason. `ops/drain.py` reports a server delay over 60 seconds and confirms the batch remains queued. It keeps other delivery errors generic. Check the queue status before restarting.

## Verification and limits

Run `python -B -m unittest discover -s collector -v` with the pinned dependencies installed. The 29 offline checks cover intake, redaction, request boundaries, queue integrity, failure recovery, acknowledgment handling and `Retry-After` timing. The HTTP tests use a mock transport or local test client.

Run `python -B -m unittest discover -s ops -v` from the project root with the same dependencies. The queue checks include `test_excessive_retry_after_stops_drain_and_keeps_batch_queued`. It puts 52 synthetic events into a temporary queue bound to a placeholder origin and token. It then runs the real `drain`, `outbox.flush` and `forward` functions against an in-process simulated transport, recording pauses instead of sleeping. A first response of HTTP 429 with `Retry-After: 120` stops the drain after one request, with no retry or pause. All events stay pending, and `failed_attempts` rises by one. A second drain resends the same front batch first and delivers all 52 events in order. No network, real telemetry or credentials are used.

The offline tests do not verify forwarding to a particular deployment or access to Windows Security logs. The optional loopback FastAPI service accepts direct submissions only. Callers should supply stable event keys across HTTP retries. The durable queue applies to the file CLI.
