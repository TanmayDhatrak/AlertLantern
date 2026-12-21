# OpenSOC-AI roadmap

The interactive lab supports alert triage, case work and offline recovery. These goals remain open to contributions.

## Engineering

- Compare stronger flow and text classifiers against held-out, independently labeled observations. Report recall and false positives alongside precision. Follow the [evaluation plan](docs/EVALUATION-PLAN.md), starting with its offline harness work.
- Establish per-user and per-host behavioral baselines with explainable deviations and normal-history controls.
- Group related events across longer windows while keeping unrelated accounts separate.
- Track indicator provenance, expiry and safe refresh with a last-known-good feed.
- Explain model routing and ensure every model-assisted answer references verified evidence. Preserve explicit opt-in for external inference.
- Build a navigable multi-alert graph of hosts, users and network relationships.

## Operational validation

Use synthetic data for pull requests. Automated checks cover Docker startup, sign-in, queued delivery, replay, restart, offline recovery and Python 3.11 and 3.13. Local backup storage has a size warning. Operators still need to verify their own restore process and disk capacity. Independent security review, real-world accuracy and sustained hosted load require separate evaluations.

Hosted telemetry delivery, provider configuration, multi-user access and expiry policies belong to each operator. Do not include operational data or credentials in this repository.
