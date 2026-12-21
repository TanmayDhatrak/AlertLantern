# Evaluation protocol and model card

See [the network model card](FLOW-MODEL.md) for the separate public benchmark. The fixture API measures alert decisions at risk 55. The classifier has a separate threshold.

## What is measured
The automated platform suite tests normalization, redaction, CSV parsing, rule source constraints, unsupported Sigma conditions, official MITRE ID validity, time-window isolation, exact IP matching, untrusted log handling, authentication, origin checks, persistent event-to-alert flow, idempotency, account isolation, alert disposition, investigations, API token scope/revocation, sample cleanup, benchmarks, and audit persistence. The tests use in-memory SQLite with a D1-like adapter. The [lab tests](OPERATIONS.md) also exercise the built Worker with Miniflare. Test live D1 separately.

The dashboard functional suite contains 12 authored cases. It intentionally checks known behaviors and overlaps the rules' design. Its precision/F1 is a regression result, not an estimate of security effectiveness in the wild. The engine-only timing excludes network, authentication, database, and rendering. Do not compare it directly to the end-to-end latency targets.

## Scoring ordered events and technique mappings

Send an authenticated `POST /api/benchmarks` request with a dataset name and 1–500 fixtures. Set `label` to true when the analyst expects an alert for that event. A risk of 55 or higher predicts an alert. For example, these two records use the same test sequence, but only the second has a matching indicator.

```json
{
  "dataset": "Two-row functional example",
  "fixtures": [
    {
      "sequence": "demo",
      "event": {"timestamp": "2026-10-01T12:00:00Z", "message": "Scheduled backup completed"},
      "label": false,
      "techniques": []
    },
    {
      "sequence": "demo",
      "event": {"timestamp": "2026-10-01T12:01:00Z", "message": "Connection", "src_ip": "192.0.2.51"},
      "label": true,
      "indicators": [{"type": "ip", "value": "192.0.2.51"}]
    }
  ]
}
```

- Omit `sequence` to score a record alone. Records in a named sequence require explicit timestamps. The engine processes them in chronological order, using input order to break ties. Each sequence has independent history that expires when evaluation finishes. Output rows retain input order and zero-based indices.
- `indicators` supplies up to 100 IP, domain or hash entries for that row only. Each accepts an optional `note`. No workspace indicators, existing event history, or language model calls participate in this check.
- Supply up to 32 catalog IDs in `techniques` for each reviewed record. An empty list means the reviewer expects zero techniques. Omit this field if no reviewer has labeled the record. `mitre.annotated` counts reviewed records. `mitre.f1` is the micro F1 across distinct event and technique pairs on those records. An exact ID match counts once, including for sub-techniques. An extra mapping counts as a false positive and an absent mapping as a false negative. Scoring covers all mapped evidence independent of the alert threshold.
- Undefined rates return `null`. The dashboard expects a numeric classification F1, so when every event is correctly predicted negative the response carries `f1: 0` and `f1Defined: false`. Report it as undefined. An undefined technique F1 remains `null`.
- `p95EngineMs` measures the nearest-rank 95th percentile of the per-event analysis times. It excludes input parsing, normalization, sorting, persistence, authentication, network and rendering. The response retains detection titles, scores, labels and technique IDs. It omits raw events and indicator notes.

## Text model card
The text model in `data/baseline-model.json` uses multinomial Naive Bayes over lowercase word tokens with Laplace smoothing. Training uses 20 authored benign and 20 authored suspicious sentences. This text classifier has no independent validation, and its scores are uncalibrated. It targets English text and can miss obfuscated, novel, context-dependent, multilingual or sparse events. Benign administrative tooling can trigger rules. A separate network flow benchmark does not evaluate the text classifier.

## Unverified acceptance targets
- Precision, recall and threat F1 of at least 0.95
- MITRE mapping F1 of at least 0.90
- At most five false positives per 10,000 benign events
- End-to-end routine p95 below two seconds and complex hosted investigation p95 below 15 seconds

Functional tests establish none of these targets. The optional model adapter has a 12-second request timeout. Measure complete investigation latency separately.

## Independent evaluation procedure
The [evaluation plan](EVALUATION-PLAN.md) turns these steps into concrete data requirements, partitions, metrics, sample sizes and harness work. It has not been run.

1. Define the exact task and allowed telemetry. Security-event text and CIC network-flow classification are different tasks.
2. Obtain datasets with usage rights, provenance, attack labels, and representative benign data. Record capture times, environments, data source identifiers, and label uncertainty.
3. Split by independent environment, host, campaign and/or capture period before preprocessing. Prevent duplicate and near-duplicate source events across splits. Keep a final untouched test set.
4. Train only on the training partition. Tune thresholds and calibrate scores on a separate validation partition. Never tune on the final test set.
5. Evaluate engines independently and together, with ablation tests. Use a controlled prevalence representative of deployment. Report confusion matrices, per-class precision/recall/F1, false-positive rate, uncertainty intervals, and coverage gaps.
6. For MITRE, use expert-reviewed multi-label ground truth and report micro/macro F1, top-k behavior, and unmapped cases. Rule configuration is not proof of correct mapping.
7. Measure end-to-end latency at realistic ingestion volume and concurrency, reporting p50/p95/p99, errors, hardware, database size, and exact source commit.
8. Test prompt-injection logs against the actual configured hosted provider, with expert review of output. The deterministic regression check alone does not validate model resistance.
9. Document unseen attacks and environmental drift. No universal 100% guarantee is credible.

## CIC-IDS2017
[UNB's dataset](https://www.unb.ca/cic/datasets/ids-2017.html) supplies labeled network flows and packet captures. It is not downloaded or scored by this release. Its numeric flow features require a dedicated feature adapter and independently trained flow classifier. Relabeling text fixtures as CIC data would be invalid. Research training and benchmark certification remain separate work.

## Reproduce
`node scripts/test.mjs` runs platform checks. `node scripts/train-baseline.mjs` regenerates the authored baseline. `node scripts/sync-mitre.mjs` refreshes official metadata and records its digest. Refreshing metadata or the model requires rerunning tests and redeploying. `POST /api/benchmarks` evaluates labeled event fixtures and saves explicit provenance supplied by the caller.
