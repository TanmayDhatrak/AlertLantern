# AlertLantern roadmap

The interactive lab supports alert triage, case work and offline recovery. This page separates what is built from what is still open. The open goals welcome contributions.

## Built

Tests for these features use synthetic data. They show that the features work as described, not how accurately they detect real attacks. The [architecture guide](docs/ARCHITECTURE.md) gives the limits of each one.

- **Behavior baselines.** Unusual hours, unfamiliar hosts, first-seen processes and unusual account or host volume, each compared with up to 30 days of the account's or host's own history.
- **Longer correlation.** Chains link related alerts across 72 hours when they share a host or account and cover at least three ATT&CK tactics.
- **Related alert graph.** A keyboard-accessible map and matching list show alerts that share a host, account, source IP or file hash within 72 hours, up to two steps away. Multi-stage chains use only host and account, because a shared gateway or common program would otherwise raise risk for unrelated accounts.
- **Indicator tracking.** Imports can record a source and an expiry. A refresh retires missing entries, and a malformed list or failed preview changes nothing. Owners can turn on a daily download of one fixed public feed, which keeps the last good list after a failure. It has been tested with a stand-in feed only.
- **Explained answers.** The investigator states how each answer was produced, and suggested steps link to the stored events and alerts behind their counts. Hosted inference stays opt-in.
- **Evaluation harness.** An offline runner replays the full pipeline, compares engines and reports intervals. It has not been run on an independent dataset.

## Open engineering goals

- **Detection quality.** Compare stronger flow and text classifiers against held-out, independently labeled observations. Report recall and false positives alongside precision. Follow the [evaluation plan](docs/EVALUATION-PLAN.md), which lists the decisions needed before a run.
- **Baseline and chain tuning.** Measure false alarms and chain precision on approved, representative history before changing thresholds.
- **More scheduled feeds.** The daily download supports one fixed public IP list. Another source needs a reviewed format, licence and address, plus the same checks for failed or shortened lists.
- **Answer quality.** Measure unsupported claims and evidence coverage in investigator answers using independent cases.

## Operational validation

Use synthetic data for pull requests. Automated checks cover Docker startup, sign-in, queued delivery, replay, restart, offline recovery and Python 3.11 and 3.13. Local backup storage has a size warning. Operators still need to verify their own restore process and disk capacity. Independent security review, real-world accuracy and sustained hosted load require separate evaluations.

Hosted telemetry delivery, provider configuration, multi-user access and expiry policies belong to each operator. Do not include operational data or credentials in this repository.
