# Network flow validation across attack families

**Keep the bundled flow scorer advisory.** None of the four strategies reached the [project goals](EVALUATION.md#unverified-acceptance-targets) of at least 95% precision, recall and F1 with at most five false positives per 10,000 benign flows. The policy that met the pooled false positive budget missed 109,124 of 119,341 attack rows.

This experiment measures how freshly trained classifiers perform when an attack family is absent from development. All rows come from the UNSW-NB15 training partition. The [bundled model's test results](FLOW-MODEL.md) use a different split and a frozen classifier. This experiment leaves that model and its threshold unchanged.

## Results

Each strategy scored 175,341 held-out rows, including 56,000 benign flows. The table pools the nine folds. False positives (FP) are counts of benign flows classified as attacks. The final column counts each distinct set of measurements once per family, including Normal, for a total of 105,936 rows.

| Strategy | Precision | Recall | F1 | FP | FP per 10,000 benign | Recall after removing repeats within families |
|---|---:|---:|---:|---:|---:|---:|
| Reference at 0.95 | 99.59% | 70.47% | 82.54% | 347 | 61.96 | 48.51% |
| Lower cutoff at 0.80 | 98.42% | 83.85% | 90.55% | 1,609 | 287.32 | 69.07% |
| Cutoff fitted to the FP budget | 99.73% | 8.56% | 15.77% | 28 | 5.00 | 6.84% |
| Equal weight per feature vector at 0.95 | 99.37% | 53.51% | 69.56% | 407 | 72.68 | 46.41% |

Reference recall varied from 8.62% on Fuzzers to 99.09% on Generic. Its average across the nine families, giving each family equal weight, was 71.20%. Removing repeats lowers pooled reference recall to 48.51%. The fitted policy exceeded five false positives per 10,000 benign flows in three individual folds and reached 5.40 after removing repeats. See the [complete report](../data/flow-validation.json) for per-fold counts, thresholds and metrics.

## Method

1. Group the 26 numeric measurements used by the [training script](../scripts/train-flow.py) by exact feature vector. There are 100,648 groups. The same vector can appear under multiple labels, so the count of distinct vectors within families is higher.
2. Hold out one attack family and one of nine groups of benign flows per fold. A digest of the measurements assigns benign groups deterministically. Remove any other rows matching held-out vectors from development in that fold. Every row appears in exactly one holdout.
3. Split remaining feature groups by digest into fitting, calibration and policy partitions. Fit two gradient-boosted classifiers per fold. The first weights each row equally. The second downweights repeated vectors so every vector has equal total training weight. Calibrate both on separate rows with logistic regression.
4. Apply the two fixed cutoffs and the fitted policy to the first classifier. Select the policy cutoff using only benign scores in the policy partition, excluding ties that would exceed the budget. Apply 0.95 to the second classifier. Score the holdout only after setting all cutoffs.

The folds share a collection environment and overlapping development data. Exact grouping does not remove near duplicates or environmental similarities. Precision depends on how frequent attacks are in the evaluated traffic. These results cover flow classification only. Before changing alert policies, evaluate on an untouched, independently collected dataset at representative prevalence and measure the complete alert pipeline.

## Reproduce locally

Use Python 3.13.1, NumPy 2.2.3 and scikit-learn 1.6.1. Place only the [training CSV described in the model card](FLOW-MODEL.md#reproduce) at `.sites-runtime/benchmark/UNSW_NB15_training-set.csv`. From the repository root run the following command.

```powershell
python scripts/validate-flow.py
```

The [validation script](../scripts/validate-flow.py) checks the input SHA-256, family labels, class coverage and separation of feature groups. It uses seed `20261220`, overwrites `data/flow-validation.json` and prints the report digest. The test CSV is unused. Keep raw data outside version control.
