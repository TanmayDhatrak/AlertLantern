# Contributing to OpenSOC-AI Community

Thank you for helping improve OpenSOC-AI. It is a security operations dashboard with detection rules, evidence review, investigations and an offline collector. Contributions of code, tests, detection ideas and documentation are welcome.

Repository: [TanmayDhatrak/opensoc-ai-community](https://github.com/TanmayDhatrak/opensoc-ai-community)

Everyone taking part must follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Ground rules

- **Use synthetic data only.** Never add real logs, personal data, hostnames, account names, IP addresses, tokens or screenshots from a real environment to issues, pull requests, tests or fixtures.
- **Report vulnerabilities privately.** Use [GitHub private vulnerability reporting](https://github.com/TanmayDhatrak/opensoc-ai-community/security/advisories/new), not a public issue.
- **Keep humans in charge.** The project never runs containment or response actions automatically. Do not add features that do.
- **Treat log text as untrusted.** Event content must never act as instructions to a model or change application behavior.
- **Describe results honestly.** Synthetic tests are functional checks, not accuracy benchmarks. Do not claim detection accuracy that has not been measured on independent data.

## Set up a local lab

You need Node.js 22.13 or newer with npm, and Git. Docker is optional.

```shell
git clone https://github.com/TanmayDhatrak/opensoc-ai-community.git
cd opensoc-ai-community
npm ci
npm run lab
```

`npm run lab` builds the app and starts a single-user lab at [http://127.0.0.1:8789/](http://127.0.0.1:8789/). The first run creates a random password in `.sites-runtime/lab-password`. Sign in with the contents of that file. Keep it private, and never paste it into an issue, a screenshot or a terminal recording.

The lab stores data locally and blocks outbound requests, including model calls and remote threat-feed previews. No external account, cloud key or real log source is needed. Keep it on loopback and do not expose it through a tunnel. Stop it with Ctrl+C. To restart without rebuilding, run `npm run lab:start`.

Follow the [operator guide](docs/USER-GUIDE.md) to load the built-in sample dataset and walk through an investigation. The [operations guide](docs/OPERATIONS.md) covers the optional Docker lab.

## Run the checks

Run these before opening a pull request. They need no network access after installation.

```shell
npm test
npm run typecheck
npm run lint
```

`npm test` runs the platform, detection, evaluation, flow-model, investigator and workspace suites against an in-memory database.

The local gateway checks need a build first:

```shell
npm run build
node --test ops/lab.test.mjs
```

The Python collector and operations tools need Python 3.11 or later and the pinned packages. Create a virtual environment inside `collector/.venv`, which Git ignores.

```shell
python -m venv collector/.venv
collector/.venv/bin/python -m pip install -r collector/requirements-lock.txt
collector/.venv/bin/python -B -m unittest discover -s collector -v
collector/.venv/bin/python -B -m unittest discover -s ops -v
```

On Windows use `collector\.venv\Scripts\python.exe` in place of `collector/.venv/bin/python`.

The collector and operations tests use mocked transports, temporary queues and synthetic events. They never contact a real service.

## Good first tasks

These three tasks are small, self-contained and teach how the project fits together.

### 1. Add a detection rule with two synthetic cases

Rules live in `lib/rules.ts` and use a Sigma-style format with a MITRE ATT&CK technique. Pick a behavior that a single event can show, such as a suspicious command line.

1. Add the rule with a new unique `id`, a clear title, a technique that exists in `data/mitre-catalog.json`, and a remediation note that asks an analyst to verify, not to act automatically.
2. In `tests/detection.test.ts`, add one synthetic event that matches and one similar benign event that must not match. Update the expected rule count in the test that checks every rule has a matching event.
3. Run `npm test`.

You can open a **Detection proposal** issue first to discuss the idea.

### 2. Support a new field alias in event normalization

`lib/event-fields.ts` maps fields from Windows, Suricata and other formats onto one common schema. Choose a field name that a common log source uses and the normalizer does not yet recognize.

1. Add the alias next to the related field.
2. Add a test that normalizes a small synthetic event using the new name and checks the result.
3. Run `npm test` and `npm run typecheck`.

### 3. Add a redaction regression test

Redaction removes common secrets before events are stored. It is implemented in `lib/engine.ts` for the dashboard and in `collector/review.py` for the collector.

1. Write a synthetic event containing a fake credential-like value, such as `password=example-not-real`, in a field or message.
2. Add a test that checks the value is replaced and that the rest of the event is kept. Use `tests/platform.test.ts` for the dashboard or `collector/test_intake.py` for the collector.
3. If the test exposes a gap, fix it in the same pull request and describe the gap.

Use clearly fake values. Never test with a real key or password, even an expired one.

## Synthetic fixtures

- Use reserved documentation addresses: `192.0.2.0/24`, `198.51.100.0/24` and `203.0.113.0/24` for IPv4, `2001:db8::/32` for IPv6, and `example.com`, `example.test` or `.invalid` for domains and email addresses.
- Use made-up names such as `lab-host-01` and `analyst`. Do not copy names from a real organization.
- Fix timestamps in tests instead of using the current time, so results do not change from day to day.
- Give events stable `idempotency_key` values when duplicate handling matters.
- The built-in dataset is in `lib/samples.ts`. Many tests count its 44 events and 10 alerts, so prefer a new fixture over changing the shared samples. The browser demo adds its own events from `demo/events.ts`.
- Do not add public dataset files such as UNSW-NB15 CSVs. They are excluded, and their own terms apply. See [the flow model card](docs/FLOW-MODEL.md).

## Privacy

- Never commit `.env` files, `.sites-runtime/`, `.wrangler/`, lab passwords, audit keys, ingestion tokens, queue files, backups, exports or logs. `.gitignore` covers these, but check your diff anyway.
- Redaction covers common patterns and can miss other sensitive values. It does not make real data safe to share.
- If you notice personal or secret data in the repository or an issue, report it privately through the vulnerability reporting link above instead of quoting it.
- Contributions that add network access, telemetry, data storage or new permissions must say so in the pull request.

## Pull requests and review

1. Open an issue first for large changes, new dependencies or changes to authentication, roles, rate limits, audit or the collector.
2. Create a branch from `main` and keep the change focused on one topic.
3. Add or update tests and documentation when behavior changes.
4. Run the checks above and list the results in the pull request template, including anything you could not test.
5. A maintainer reviews every pull request. Security-sensitive changes may need a second reviewer. Expect questions and requested changes; they are a normal part of review.
6. Maintainers merge after the checks pass and review is approved.

Use clear commit messages in the imperative mood, for example `Add alias for Suricata src_port`.

## License

OpenSOC-AI Community is licensed under the [Apache License 2.0](LICENSE). By submitting a contribution, you agree that it is licensed under the same terms, as described in section 5 of the license. Make sure you have the right to submit it.

Third-party materials keep their own licenses. See [NOTICE](NOTICE), including the MITRE ATT&CK terms in `data/mitre-catalog.LICENSE.txt`. Do not add code or data with an incompatible license.
