# Deployment and recovery

## Run a local lab

Start with [local operations](OPERATIONS.md) and [a sample investigation](USER-GUIDE.md). The Node and Compose launchers run a single-owner gateway on loopback at `http://127.0.0.1:8789`. The lab requires no hosted account. Its password is in `.sites-runtime/lab-password`. Keep this file, all state directories and backup exports private.

The gateway authenticates requests and supplies the application identity. The Worker trusts this identity. Never expose the Worker directly, publish the gateway on a public interface or use a preview identity for network access. The lab runs the built Worker with local D1 and R2 emulation and applies its SQL migrations at startup. Outbound Worker requests are disabled. Models and the Python collector are optional separate tools.

## Plan an independent deployment

This distribution includes a local lab. Operating a network service requires a separate hosting and identity design. Before accepting data, check each boundary in a staging environment.

1. Build with `npm ci` and `npm run build`. Run the [verification checks](OPERATIONS.md#repeatable-local-verification) against synthetic data. Verify that the application can load its client assets and server modules.
2. Put the Worker behind a trusted HTTPS gateway that authenticates every request, strips client-supplied identity headers and supplies its own stable, unique user identity. Restrict direct Worker access. Configure sign-in and sign-out for this gateway and verify rejection of unauthenticated requests. See [permissions and trust boundaries](SECURITY.md).
3. Provision a D1 database bound as `DB` and a private R2 bucket bound as `BUCKET`. Back up existing data. Apply only pending SQL migrations from `drizzle/` in filename order. The initial schema creates seven application tables. The next migration adds `request_windows`, audit actor and signature fields, and case tasks and sample scope. `0002` adds indicator source and expiry fields, and `0003` adds `host_days`. `0004` adds `feed_schedules`. `0005` adds the parent program of each event, and `0006` adds `custom_rules` with the country and domain of each event. Apply `0003` to `0006` before deploying this version, because intake reads and writes them. Test upgrades and rollback on a disposable database first. Rolling back code does not undo schema changes.
4. Store `SOC_AUDIT_KEY` as a stable, randomly generated server secret of at least 32 characters. Do not commit configuration values. Leave `SOC_TEAM_JSON` unset for separate workspaces. A role map requires a trusted identity source and separate gateway access controls.
5. Leave `SOC_RETENTION_DAYS` unset to disable automatic expiry. Enable [model services](INVESTIGATOR.md) and outbound feed requests only under a reviewed data policy. Daily feed downloads stay off until an owner turns them on in the app. Add a Cron Trigger, such as `17 * * * *`, if they should also run while nobody uses the workspace. Without one, a due download starts after the next successful change. Use separate credentials for each environment and keep credentials out of tickets and build logs.
6. Check workspace isolation, role permissions, a sample import, alert and case operations, audit verification and a snapshot download. Restore a copy offline. Review all [API limits](API.md) before connecting a collector.

## Snapshots and expiry

The first eligible write per workspace on an active UTC day attempts a snapshot. Imports and case edits qualify. Reading the dashboard does not create a snapshot. The server verifies the uploaded bytes by SHA-256 and retains up to seven active days. A snapshot failure leaves the data write committed. Inspect the latest snapshot time in Settings and monitor server warnings.

An owner can download a current export from `GET /api/backup` or the last stored copy from `GET /api/backup/latest`. The export contains plaintext events, alerts, cases, indicators, benchmarks and audit entries. It omits owner fields, credentials and request counters. Exports fail above 5,000 rows per table or 12 MiB overall. Arrange independent backups before reaching those limits.

An optional retention window of 7–3,650 days applies after a newly verified snapshot. A sweep removes at most 500 live events with no linked alert and with both event and receipt timestamps older than the window. It also removes live hourly host counts for days before the window. It preserves samples, alerts, cases and audit records. Backups omit the host counts, so a restored workspace learns its host volume baseline again. Earlier snapshots follow their own retention cycle.

Follow the [offline restore rehearsal](OPERATIONS.md#back-up-and-verify) to check a copy. Preserve separate encrypted backups and test recovery regularly. A full service restore needs a reviewed migration, owner mapping, audit key handling and new collector credentials.
