# AlertLantern 2.2 · Local operations

## Start the lab without Docker

Use Node.js 22.13 or newer and npm. From the repository root, run these commands.

```sh
npm ci
npm run lab
```

The launcher builds the app and creates a local password in `.sites-runtime/lab-password`. Open [the local dashboard](http://127.0.0.1:8789/) and enter the contents of that file. Keep it private. Never paste its contents into an issue, terminal recording or screenshot. Follow the [sample investigation](USER-GUIDE.md) using the built-in fixtures. No external account, production log access or model-provider key is required.

The lab uses the built Worker with local storage, a password gateway and a single workspace. It blocks outbound Worker requests, including remote indicator previews and model calls. Keep the gateway on loopback and do not expose it through a tunnel. Use Ctrl+C in the server terminal to stop it. For other environments, review the [deployment boundaries](DEPLOYMENT.md).

## Start an isolated Docker lab

Stop the local Node lab first so port 8789 is free. Use Docker Engine with Linux containers, Compose v2 and Node 22.13+ for the secret generation helper. Skip the first command if the lab password file already exists. Run from the repository root. The first build needs internet access for official base images, npm and PyPI. Review the build context before adding source files. Never put real data or secrets inside application source directories.

```powershell
node -e "const fs=require('node:fs');fs.mkdirSync('.sites-runtime',{recursive:true});fs.writeFileSync('.sites-runtime/lab-password',require('node:crypto').randomBytes(32).toString('hex'),{flag:'wx',mode:0o600})"
docker compose config --quiet
docker compose up --build dashboard
```

The helper generates a new 64-character hexadecimal secret without printing or replacing it. On later runs skip the generation command. Keep this file readable only by the workstation owner and the container's node user. The source secret is a read-only Compose file mount, so the container needs permission to read it. On Linux the image's node user uses UID 1000.

Open [the loopback lab](http://127.0.0.1:8789/). Use the secret from the file as the local password. Never enter an account password. The single-owner lab uses an eight-hour, HTTP-only, same-site session. Signing out expires the session. A restart invalidates sessions but keeps data in the `lab-data` volume. Stop with `docker compose down`. Keep the volume and a separate export if the records matter.

Compose publishes the gateway only on 127.0.0.1. Do not publish the Worker, forward this port, expose the daemon or use this lab over a network. The gateway checks Host, browser Origin and a session or collector credentials. It forwards only selected headers and sets the lab identity itself. The Worker has a separate random internal key. Outbound Worker HTTP requests are disabled in the lab, including hosted AI and remote feed retrieval. The lab uses local Miniflare D1, local bucket storage, a separate volume audit key, local SQL migrations and the built Worker. It does not exercise hosted authentication or a real distributed D1 cluster.

## Check input and manage queued delivery

A second Docker build target runs the collector CLI with networking disabled. For a reviewed synthetic fixture file on the workstation, bind only that file as read-only. The unprivileged container user needs read permission.

```powershell
docker compose --profile tools build collector
$file = (Resolve-Path -LiteralPath .\reviewed-synthetic.jsonl).Path
docker compose --profile tools run --rm --volume "${file}:/review/input.jsonl:ro" collector
```

For authorized delivery, use the workstation collector described in [COLLECTOR.md](COLLECTOR.md). For a **local lab only** set SOC_URL to `http://127.0.0.1:8789`, SOC_SITE_BEARER to the lab secret and SOC_INGEST_TOKEN to a token issued inside this local lab. Never reuse production credentials here. The gateway sends the ingestion token to the API for validation and does not forward the lab password. When changing destinations, create a separate queue. The queue is a plaintext SQLite file containing reviewed data. Store it in an access-restricted folder outside the repository.

```powershell
$queue = Join-Path $env:LOCALAPPDATA 'alertlantern-reviewed.sqlite'
collector\.venv\Scripts\python.exe ops\drain.py $queue
```

The default command only displays the pending counts. With explicit approval for the queued data, the following invocation transmits a bounded number of batches.

```powershell
collector\.venv\Scripts\python.exe ops\drain.py $queue --send-reviewed --max-batches 100 --per-minute 60
```

Run one sender per queue. Each invocation processes at most the initial queue depth, 1–1,000 batches, and waits between batches at a nominal 1–120 batches per minute. The underlying collector can retry transient failures. Incomplete acknowledgements leave the affected batch in the queue and stop the run. Check pending counts before restarting. The local outbox caps payloads at 100 MiB. A managed queue, horizontal failover and multiple concurrent consumers are outside the scope of this file workflow.

## Back up and verify

Use the owner-only backup download for a fresh portable export. It excludes API tokens, rate counters and owner fields. Exports have a limit of 5,000 rows per table and 12 MiB overall. An oversized export must be resolved without discarding records needed for recovery.

For optional periodic **local lab** snapshots set `$env:LAB_BACKUP_HOURS='24'` before starting Compose. Values 1–596 run at startup and at that hourly interval while the lab is running. Zero is disabled. Local snapshots live under `/var/lib/opensoc/backups` inside the data volume. After each successful write the lab warns on its console when generated local snapshots total 512 MiB or more. The warning leaves every file in place. Check free space and confirm a separate copy restores successfully before archiving older snapshots. Snapshot errors appear on the dashboard service's console. Copy successful backups to an independently protected, encrypted location outside the volume. Never commit these records.

```powershell
docker compose cp dashboard:/var/lib/opensoc/backups "$env:LOCALAPPDATA\alertlantern-snapshots"
```

Validate a downloaded or copied JSON file before relying on it. Set `$snapshot` to its absolute path. The first command tests restoration in memory. The second writes a **new**, offline SQLite file without overwriting existing data. Use Python 3.11+ on a filesystem supporting hard links.

```powershell
python -B ops/restore.py $snapshot
python -B ops/restore.py $snapshot --output "$env:LOCALAPPDATA\alertlantern-recovery.sqlite"
```

The tool checks the export shape, table set, required fields, parseable JSON columns, unique keys, linked records and SQLite integrity. It prints counts and a SHA-256 digest. Compare that digest with an independently preserved copy. Structural checks cannot prove authenticity or detect every omission. Exported records are assigned the offline owner. The offline copy cannot verify source audit signatures without the original identity and key. Never replace a running D1 database with this file. Live recovery requires a separately reviewed migration and freshly issued credentials.

## Repeatable local verification

Use the collector environment with the pinned dependencies from [COLLECTOR.md](COLLECTOR.md).

A reference run used Node 22.13.0. It processed 2,000 synthetic events, generated 112 alerts and suppressed 100 replayed records. Total wall time for this mix was 1,156.2 ms, or 1,729.8 events per second in this isolated adapter. Results vary with machine load.

| Handler | Timed requests | p50 ms | p95 ms | p99 ms |
|---|---:|---:|---:|---:|
| Intake, 25 records | 80 | 27.08 | 69.28 | 84.61 |
| Overview | 80 | 8.92 | 17.67 | 27.42 |
| Alert queue | 80 | 7.42 | 15.87 | 18.32 |
| Offline investigation | 20 | 12.74 | 76.14 | 79.80 |

The cross-language rehearsal restored 44 synthetic events, 10 alerts, one linked case, one indicator, five audit records and one benchmark. The token table was empty in the offline copy.

```powershell
node ops/load.mjs
node ops/verify-backup.mjs
collector\.venv\Scripts\python.exe -B -m unittest discover -s ops -v
npm.cmd run build
node --test ops/lab.test.mjs
```

The load check uses the bundled request handlers, isolated synthetic tenants and a single in-memory SQLite test adapter. It disables external requests. Four clients issue 20 batches of 25 events each, read the overview and queue after each batch, investigate every fourth batch and replay the first batch under the same keys. It verifies tenant separation, event totals, alert creation and deduplication. Handler times include request construction, validation, detection, local SQL and response decoding. They exclude network latency, actual platform sign-in, distributed storage, GPU inference and browser rendering. The four clients interleave on one Node event loop. Production throughput needs a separate test.

The recovery rehearsal creates synthetic rows across all seven exported tables and a disposable ingestion token, downloads through the embedded route, verifies the token table is absent and restores into a new temporary SQLite file. The lab tests require a built `dist` directory for the actual Worker check. Run the Compose startup check on a Docker-capable machine. The Worker tests do not run Docker.
