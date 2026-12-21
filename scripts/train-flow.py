"""Train the optional UNSW-NB15 flow scorer. No network access or raw row exports."""
import os
for variable in ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS"):
    os.environ[variable] = "2"

import csv
import hashlib
import json
from pathlib import Path

import numpy as np
from sklearn import __version__ as sklearn_version
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import confusion_matrix, brier_score_loss

ROOT = Path(__file__).resolve().parents[1]
INPUT = ROOT / ".sites-runtime" / "benchmark"
SPLITS = {
    "training": (175341, "bec7dd5ec88dc2a0ccc7a07879d338395ed7421750f675fd0339e07dfe0648fa"),
    "testing": (82332, "734fe6642edf758f7c94d7d9149426b49d202fe8e7bf0bef47392489c3c0a559"),
}
# Only numeric flow statistics. No identifiers, record order, target or attack category.
COLUMNS = "dur spkts dpkts sbytes dbytes sttl dttl sloss dloss sinpkt dinpkt sjit djit tcprtt synack ackdat smean dmean ct_srv_src ct_state_ttl ct_dst_ltm ct_src_dport_ltm ct_dst_sport_ltm ct_dst_src_ltm ct_src_ltm ct_srv_dst".split()
THRESHOLD = 0.95
SEED = 20261220


def load(part):
    n, expected = SPLITS[part]
    path = INPUT / f"UNSW_NB15_{part}-set.csv"
    with path.open("rb") as file:
        if hashlib.file_digest(file, "sha256").hexdigest() != expected:
            raise ValueError(f"Unexpected {part} input digest")
    x = np.empty((n, len(COLUMNS)), dtype="<f8")
    y = np.empty(n, dtype=np.int8)
    with path.open(encoding="utf-8-sig", newline="") as file:
        rows = csv.reader(file)
        header = next(rows)
        indices = [header.index(name) for name in COLUMNS]
        target = header.index("label")
        for i, row in enumerate(rows):
            x[i] = [row[k] for k in indices]
            y[i] = int(row[target])
    if i + 1 != n or not np.isfinite(x).all() or x.min() < 0 or set(y) != {0, 1}:
        raise ValueError(f"Invalid {part} measurements")
    # Hash just the selected features so identical vectors cannot straddle fit/calibration.
    keys = np.array([hashlib.sha256(r.tobytes()).digest() for r in x], dtype="V32")
    return x, y, keys


def metrics(y, p, threshold):
    tn, fp, fn, tp = map(int, confusion_matrix(y, p >= threshold, labels=[0, 1]).ravel())
    def ratio(a, b):
        return round(a / b, 7) if b else None
    return dict(n=len(y), tp=tp, tn=tn, fp=fp, fn=fn, precision=ratio(tp, tp+fp),
                recall=ratio(tp, tp+fn), f1=ratio(2*tp, 2*tp+fp+fn),
                falsePositivesPer10k=ratio(fp*10000, fp+tn), brier=round(brier_score_loss(y, p), 7))


def train():
    x, y, train_keys = load("training")
    calibration = train_keys.view("u1").reshape(-1, 32)[:, 0] < 51
    model = HistGradientBoostingClassifier(max_iter=80, learning_rate=0.11, max_leaf_nodes=15,
        min_samples_leaf=65, l2_regularization=1.0, early_stopping=False, random_state=SEED)
    model.fit(x[~calibration], y[~calibration])
    scaler = LogisticRegression(random_state=SEED).fit(
        model.decision_function(x[calibration]).reshape(-1, 1), y[calibration])
    # The export contains only numeric split thresholds and leaf weights.
    trees = []
    for (predictor,) in model._predictors:
        trees.append([[int(n["feature_idx"]), float(n["num_threshold"]), int(n["left"]),
                       int(n["right"])] if not n["is_leaf"] else [float(n["value"])]
                      for n in predictor.nodes])
    artifact = dict(columns=COLUMNS, threshold=THRESHOLD, intercept=float(model._baseline_prediction.item()),
                    slope=float(scaler.coef_.item()), offset=float(scaler.intercept_.item()), trees=trees)
    # Test labels are accessed only after fitting, calibration and threshold selection.
    test, truth, test_keys = load("testing")
    p = scaler.predict_proba(model.decision_function(test).reshape(-1, 1))[:, 1]
    novel = ~np.isin(test_keys, train_keys)
    _, unique_indices = np.unique(test_keys[novel], return_index=True)
    keep = np.flatnonzero(novel)[unique_indices]
    report = dict(dataset="UNSW-NB15", sklearn=sklearn_version, numpy=np.__version__, splits=SPLITS,
                  fit=int((~calibration).sum()), calibration=int(calibration.sum()), threshold=THRESHOLD,
                  overlap=int((~novel).sum()), test=metrics(truth, p, THRESHOLD),
                  distinctUnseen=metrics(truth[keep], p[keep], THRESHOLD))
    (ROOT / "data" / "flow-model.json").write_text(json.dumps(artifact, separators=(",", ":"), allow_nan=False)+"\n", encoding="utf-8")
    (ROOT / "data" / "flow-evaluation.json").write_text(json.dumps(report, indent=2, allow_nan=False)+"\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    train()
