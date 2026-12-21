# Network flow model · 2.1.0

This is a binary classifier for [UNSW-NB15](https://research.unsw.edu.au/projects/unsw-nb15-dataset) numeric flow statistics. It cannot classify general log messages. It only scores events explicitly marked `source: "unsw-nb15"` with all 26 fields from `data/flow-model.json` present as finite nonnegative measurements. Invalid or missing measurements yield no model evidence. A score of at least 0.95 adds an advisory finding with 45 risk points. This alone stays below the 55-point alert threshold. Use the event explorer to inspect the finding. Do not treat an unflagged flow as safe.

## Results from the frozen export

| Evaluation | Rows | TP | FP | TN | FN | Precision | Recall | F1 | False alarms per 10,000 benign |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Published test split | 82,332 | 39,360 | 692 | 36,308 | 5,972 | 98.27% | 86.83% | 92.20% | 187.0 |
| Distinct unseen feature vectors | 52,582 | 13,666 | 647 | 32,992 | 5,277 | 95.48% | 72.14% | 82.19% | 192.3 |

These figures measure the classifier at its threshold, separately from the application's risk and alert logic. They do not establish SOC accuracy, unknown-attack performance, or production latency. Recall and false alarms miss the project targets. The classifier is for review only.

## Method and limits

- The training partition contains 175,341 rows. Identical vectors of the selected 26 numeric measurements stay together. The first byte of a SHA-256 digest of their little-endian float64 representation assigns values below 51 to calibration. The other rows fit 80 gradient-boosted trees, with at most 15 leaves each. The split gives 140,231 fitting and 35,110 calibration rows.
- Logistic calibration uses only calibration margins. The score cutoff was fixed at 0.95 before evaluating test labels. Identifiers, record position, attack class and label are excluded from features. The separate synthetic text baseline remains unchanged.
- The official test split contains 8,693 records with exact model input vectors seen during fitting or calibration. The second result excludes them and keeps the first occurrence of each remaining vector. A feature match does not imply two underlying network sessions are identical. Collapsing repeats changes prevalence. The reduced set still shares the same collection environment.
- UNSW-NB15 is a controlled research dataset. Its features can encode collection-specific behavior. Assess a separately sourced environment and preserve a new untouched test set before further tuning. No raw training or test records ship with the application.

## Reproduce

Use Python 3.13, NumPy 2.2.3 and scikit-learn 1.6.1. Place the unmodified [training CSV](https://huggingface.co/datasets/Mouwiya/UNSW-NB15/blob/main/UNSW_NB15_training-set.csv) and [test CSV](https://huggingface.co/datasets/Mouwiya/UNSW-NB15-small/blob/main/UNSW_NB15_testing-set.csv) in the ignored `.sites-runtime/benchmark/` directory. The trainer verifies both digests before using each file. The verifier runs the exported TypeScript model on the test partition and compares all four confusion counts and the Brier score with the training report.

```powershell
python scripts/train-flow.py
node scripts/verify-flow.mjs
npm.cmd test
npm.cmd run typecheck
```

The JSON model export reads scikit-learn's internal tree representation. Use the tested version and rerun parity checks after any library change. The exact metrics, file digests and package versions are in [flow-evaluation.json](../data/flow-evaluation.json).

## Dataset acknowledgements

Before obtaining the training or testing CSVs, review [UNSW's dataset terms](https://research.unsw.edu.au/projects/unsw-nb15-dataset). The authors grant academic research use and request agreement for commercial use of the dataset. The original data is excluded from this repository. Cite the five papers listed below when using the dataset.

Nour Moustafa and Jill Slay, “UNSW-NB15: a comprehensive data set for network intrusion detection systems (UNSW-NB15 network data set),” MilCIS, IEEE, 2015. [DOI](https://doi.org/10.1109/MilCIS.2015.7348942)

Nour Moustafa and Jill Slay, “The evaluation of Network Anomaly Detection Systems: Statistical analysis of the UNSW-NB15 dataset and the comparison with the KDD99 dataset,” Information Security Journal: A Global Perspective, 2016. [Dataset and references](https://research.unsw.edu.au/projects/unsw-nb15-dataset)

Nour Moustafa et al., [geometric area analysis for anomaly detection on large-scale networks](https://doi.org/10.1109/TBDATA.2017.2715166), IEEE Transactions on Big Data, 2017.

Nour Moustafa et al., [statistical decision-making using finite Dirichlet mixture models for intrusion detection](https://doi.org/10.1007/978-3-319-59439-2_5), Data Analytics and Decision Support for Cybersecurity, Springer, 2017, pp. 127–156.

Mohanad Sarhan, Siamak Layeghy, Nour Moustafa and Marius Portmann, [NetFlow Datasets for Machine Learning-Based Network Intrusion Detection Systems](https://doi.org/10.1007/978-3-030-72802-1_9), BDTA 2020 and WiCON 2020 proceedings, Springer.
