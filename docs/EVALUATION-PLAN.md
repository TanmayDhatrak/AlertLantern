# Independent detection evaluation plan

Status: **plan only. Not yet run.** No result in this repository establishes the [acceptance targets](EVALUATION.md#unverified-acceptance-targets). This document defines how an independent evaluation should be prepared, run and reported. It extends the [general procedure](EVALUATION.md#independent-evaluation-procedure) with concrete decisions. Running it requires a dataset approved by the project owner, as described in [Decisions required before a run](#decisions-required-before-a-run).

## 1. Questions

The evaluation answers these questions, each separately:

1. **Alert decision.** Across a representative mix of benign and malicious security events, how often does the complete pipeline raise an alert (risk ≥ 55) for malicious activity, and how often for benign activity?
2. **Per-family behaviour.** How do precision, recall and false alarms vary by attack family, data source and environment?
3. **Engine contribution.** What does each engine add or cost? The engines are rules, ten-minute correlation, behaviour baselines, multi-stage chains, indicators, the command model, the process tree, the sign-in, email and DNS checks, small warnings over days and the flow classifier.
4. **ATT&CK mapping.** When the pipeline assigns techniques, how well do they agree with expert labels?
5. **Incident linking.** Do multi-stage chains connect alerts that belong to one incident and keep unrelated activity apart?

Questions 1, 2 and 4 map onto the existing acceptance targets. Questions 3 and 5 have no target yet. Report them descriptively.

Out of scope: end-to-end latency and load, which need staging infrastructure, and language-model answer quality and prompt-injection resistance, which need an approved provider. Each needs its own plan.

## 2. Current evidence and gaps

| Component | Existing measurement | Gap |
|---|---|---|
| Rules and correlation | 12 authored functional cases. These overlap rule design and are a regression check only | No independent data |
| Flow classifier | UNSW-NB15 test split and family holdouts. Distinct unseen vectors: 95.48% precision, 72.14% recall ([model card](FLOW-MODEL.md), [validation](VALIDATION.md)) | Single collection environment. Recall and false alarms miss targets |
| Command model | Public commands with techniques and one Windows machine held out: 48.0% of 248 attack tests flagged, 0 of 210 commands on that machine ([model card](COMMAND-MODEL.md)) | Written tests, not real intrusions. Small sample of normal machine activity |
| Behaviour baselines, multi-stage chains | Synthetic unit and intake tests | Not exercised by `POST /api/benchmarks` (see §8) |
| Indicators | Synthetic matching tests | Results depend entirely on the feed. Evaluate the matching logic, not feed quality |

## 3. Data requirements

A qualifying dataset must meet every item below. Record each item in the run manifest (§7).

- **Rights.** Written terms that allow evaluation and publication of aggregate metrics. Record licence text and any academic-use limits. Raw records never enter this repository.
- **Provenance.** Collection environment, capture period, sensors, operating systems and data-source identifiers.
- **Labels.** Labels at event level, plus at least sequence or incident level. Each malicious record needs an attack family. Expert-reviewed ATT&CK technique labels are needed for a subset of at least 300 records. Record label method, reviewers and known uncertainty. Mark records whose label is disputed and report them separately, never silently drop them.
- **Benign volume.** Representative benign activity from the same environments, not only the gaps between attacks. See §5 for minimum counts.
- **Field coverage.** Fields the normalizer understands: timestamp, host, user, action, outcome, process, command and IP addresses. Record the fraction of records where each field is present. Missing fields disable engines, and that must be visible in the report.
- **Independence.** At least one environment or capture period never used by anyone tuning rules, thresholds or baselines in this project. This is the final test set.

Candidate public sources include Windows and Sysmon attack-simulation collections such as the OTRF Security Datasets and Splunk attack_data, and network collections such as CIC-IDS2017. Each must be checked against the requirements above, and especially for benign volume, which simulation collections often lack. Data from the owner's own systems is a separate owner decision with its own privacy review. It is not covered by this plan.

## 4. Partitioning

1. **Split before any processing,** by environment, then by capture period, then by host. Never split randomly by record. Events from one host, session or campaign stay in one partition.
2. **Three partitions:**
   - Development: rule authoring and debugging.
   - Validation: threshold, baseline-minimum and chain-window choices.
   - Final test: touched once per frozen commit.
3. **Deduplicate across partitions.** Remove exact duplicates of normalized events. Flag near-duplicates (same host, process, command and outcome within one second) and report their count.
4. **History warm-up.** Behaviour baselines need 30 days of prior events, and chains need 72 hours. Give each test environment a warm-up period that is replayed but not scored. Report the warm-up length and score only events after it.
5. **Freeze before scoring.** Record the commit, rule catalog digest, model files and every threshold before the final test set is opened. Any change afterwards starts a new run, and the old result stays in the report.

## 5. Metrics and sample sizes

All metrics apply at the alert threshold of risk 55 unless stated. Report counts as well as rates.

- **Event-level:** confusion matrix, precision, recall, F1, and false alarms per 10,000 benign events.
- **Per family and per data source:** the same metrics, with interval estimates. Families with fewer than 30 malicious events are reported as counts only.
- **Prevalence:** report precision at the dataset's prevalence and recomputed at stated deployment prevalences of 0.1%, 1% and 5%. Precision depends on prevalence. Recall and the false-alarm rate do not.
- **ATT&CK mapping:** micro and macro F1 over event–technique pairs on reviewed records, scored as [`mitre`](EVALUATION.md#scoring-ordered-events-and-technique-mappings) does today. Also count records with techniques but no alert, and alerts with no technique.
- **Incident linking:** for alerts carrying chain evidence, report link precision (the fraction of chain links joining alerts from the same labelled incident). Also report incident recall: the fraction of labelled multi-stage incidents (three or more alerts, three or more tactics) where the final stage carries chain evidence.
- **Intervals:** 95% intervals from a cluster bootstrap that resamples hosts or sequences, not single events, because events within a host are correlated. Use 2,000 resamples. Also report Wilson intervals for comparison.

Minimum sizes for the final test set, derived from one-sided 95% bounds and assuming independence. Correlated events need more.

| Target | Minimum | Reasoning |
|---|---|---|
| ≤ 5 false alarms per 10,000 benign | ≥ 30,000 benign events | At 6 observed false alarms (2.0 per 10,000) the exact upper bound is 3.95. At 9 it is 5.24, which fails. With 6,000 benign events, only zero false alarms can pass |
| Recall ≥ 0.95 | ≥ 1,000 malicious events | An observed 0.97 gives a lower bound of 0.960. With 300 events it gives 0.949, which fails |
| ATT&CK F1 ≥ 0.90 | ≥ 300 reviewed records | Interval reported. The target is assessed on the point estimate and its interval |

A target is **met** only if the lower interval bound (for recall, precision and F1) or upper bound (for false alarms) clears it on the final test set. A point estimate alone is reported as "consistent with" or "below" the target, never "met".

## 6. Engine ablation

Run the final test set once per configuration, with the same frozen commit:

1. All engines (primary result).
2. Each engine disabled in turn.
3. Rules only.

Report the change in recall and false alarms for each. An engine whose removal lowers false alarms without measurable recall loss is a candidate for demotion to advisory. Make that decision on validation data, never on the final test set.

## 7. Run manifest and report

Each run produces a manifest kept outside the repository with the raw data. Only aggregate results are published. The manifest records:

- dataset name, version, licence and SHA-256 of every input file;
- partition rules, warm-up length and record counts per partition;
- commit, rule catalog digest, model file digests and all thresholds;
- configuration for each ablation;
- environment: Node and Python versions and hardware;
- reviewer names or roles for labels, and the label method.

The published report contains the manifest summary, every metric in §5 with intervals, the ablation table, field-coverage fractions, disputed-label counts, and a limitations section. It also states which targets were met under §5's rule. Publish results that miss targets as well.

## 8. Offline harness work before a run

Status: all five items are built and tested with synthetic fixtures. See [full-pipeline replay, ablation and offline runs](EVALUATION.md#full-pipeline-replay-ablation-and-offline-runs). They have not been run on an independent dataset.

These changes can be built and tested with synthetic fixtures before any dataset is approved:

1. **Full-pipeline replay.** `evaluate()` in `lib/evaluation.ts` passes only ten-minute history and fixture indicators to `analyze`. Give each sequence its own baseline history and prior alerts, as intake does, so behaviour baselines and chains are measured. Keep the current API behaviour for existing callers. *Built: `pipeline: "full"`.*
2. **Warm-up support.** Mark fixtures as replay-only so that they build history without being scored.
3. **Ablation switches.** Disable named engines for an evaluation run only, never for intake.
4. **Offline batch runner.** A command-line script that reads a local labelled file outside the repository, writes aggregate metrics and the manifest, and never uploads data. The 500-fixture API limit stays in place for the hosted API.
5. **Interval and incident metrics.** Cluster bootstrap, Wilson intervals and incident-linking metrics, with tests on synthetic data whose answers are known.

## Decisions required before a run

- **Dataset.** Which source or sources, confirmed against §3, including licence terms.
- **Storage.** Where raw data and manifests live, outside this repository, and who can access them.
- **Labels.** Who reviews ATT&CK labels.
- **Deployment prevalence.** The prevalences that matter for reporting.
- **Publication.** Whether and where aggregate results are published.

Until these are decided, the acceptance targets remain unverified and the project makes no detection-accuracy claim.
