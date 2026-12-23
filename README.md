# AlertLantern

**A free SOC analyst practice lab. Investigate security alerts in your browser, no sign-up.**

Follow a suspicious sign-in from the first failed attempt to the final case note. AlertLantern is an open-source blue team lab for practicing alert triage and incident response, built with React, TypeScript and Python.

[**Open the interactive demo ↗**](https://tanmaydhatrak.github.io/TanmayPortfolio/alertlantern/) · [Run locally](#run-locally) · [Contribute](CONTRIBUTING.md) · [Report an issue](https://github.com/TanmayDhatrak/AlertLantern/issues/new/choose) · [Apache 2.0](LICENSE)

## Why we built it

Security events often arrive as isolated rows. A failed login, a later success and a suspicious process may tell one story or three unrelated ones. AlertLantern lets analysts trace the sequence, question the evidence and record a decision in one place.

[What the project solves and what we built](docs/PROJECT.md) · [Release history](CHANGELOG.md) · [Roadmap](ROADMAP.md)

## Practice: investigate failed login attempts

The [browser demo](https://tanmaydhatrak.github.io/TanmayPortfolio/alertlantern/) is a small SOC simulator with a fixed set of alerts. It loads **129 synthetic events, 19 alerts and 9 hosts**. No sign-in or installation is required. Each tab uses its own in-memory SQLite database. Reload to reset your work. Use synthetic examples only.

1. Open **Alert queue** and select **Successful login after repeated failures**.
2. Select **Review evidence**. Compare the six failures and the subsequent success with the host timeline. Ask “What evidence is missing?”
3. Create an investigation, link a second alert and add a follow-up task. Record what you would verify before closing the case.

Then read **Incident stories**. One of them follows an email to a laptop and on to a cloud account.

In **Practice cases**, three live attacks unfold while a clock runs. Five more incidents have no clock. All of them score your decisions and explain what you missed. Some are false alarms.

## Run locally

Install Node.js 22.13 or newer, npm and Git. The single-user lab runs on your computer with persistent local storage, so you can add it to a SOC home lab.

```sh
git clone https://github.com/TanmayDhatrak/AlertLantern.git
cd AlertLantern
npm ci
npm run lab
```

Open [the local lab](http://127.0.0.1:8789/). Use the password generated in `.sites-runtime/lab-password`. Keep it private. Select **Load sample dataset** to begin. After the first build, use `npm run lab:start` to restart. Rebuild after changing the code.

## Explore the project

| Area | What to try | Guide |
|---|---|---|
| Detection | Inspect curated rules, time-window correlations and ATT&CK mappings | [Architecture](docs/ARCHITECTURE.md) |
| Search | Ask “failed logins followed by a success on the same computer” and see the exact query | [Search](docs/SEARCH.md) |
| Process tree | See which program started each command | [Process tree](docs/PROCESS-TREE.md) |
| Your own rules | Write a rule and test it on past events before you turn it on | [Rule workshop](docs/RULES.md) |
| Incident stories | Read related alerts as one timeline and see who collects the most warnings | [Stories and risk scores](docs/INCIDENTS.md) |
| Cloud, email and DNS | Check Microsoft 365 sign-ins, email and DNS records | [Online logs](docs/ONLINE-LOGS.md) |
| Investigation | Trace evidence, ask follow-up questions and prioritize checks offline | [Investigator](docs/INVESTIGATOR.md) |
| Collector | Validate synthetic events and rehearse ordered delivery after a retry | [Collector](docs/COLLECTOR.md) |
| Operations | Rehearse snapshot recovery and check data boundaries | [Operations](docs/OPERATIONS.md) |
| Evaluation | Examine detection trade-offs on unseen flow families | [Validation](docs/VALIDATION.md) |

The browser demo runs the dashboard and detection logic locally through WebAssembly. It disables ingestion, remote model calls and external feed previews. Use `npm run demo` to generate static files in `dist/demo`. The local lab supports additional workflows. Read the [deployment boundaries](docs/DEPLOYMENT.md) before considering any network deployment.

## Help improve AlertLantern

We welcome synthetic detection fixtures, accessible UI improvements, clearer recovery instructions and independent evaluations. See the [contribution guide](CONTRIBUTING.md), [roadmap](ROADMAP.md) and [community standards](CODE_OF_CONDUCT.md). Report sensitive issues [privately](SECURITY.md).

The Windows command model is advisory. It flagged 48.0% of attack tests kept out of training, and none of 210 normal commands from an unseen machine. It flagged only 17.9% of lines from recorded attacks. See the [command model card](docs/COMMAND-MODEL.md).

The flow scorer is advisory. Its distinct unseen evaluation measured 95.48% precision and 72.14% recall. Independent production accuracy and operating capacity remain open questions. See the [model card](docs/FLOW-MODEL.md).

Original code is licensed under [Apache 2.0](LICENSE). Third-party components and data have [separate notices](NOTICE).
