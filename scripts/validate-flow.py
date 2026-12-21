"""Cross-family validation. This script never fits or overwrites a deployment artifact."""
import os
for name in ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS"):
    os.environ[name] = "1"

import csv
import hashlib
import json
from pathlib import Path
import platform
import runpy

import numpy as np
import sklearn
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.linear_model import LogisticRegression

ROOT = Path(__file__).resolve().parents[1]
# Reuse the digest-checked training loader and 26 measurements, without calling train().
TRAINER = runpy.run_path(str(ROOT / "scripts" / "train-flow.py"))
SEED = TRAINER["SEED"]
FAMILIES = ("Analysis", "Backdoor", "DoS", "Exploits", "Fuzzers", "Generic", "Reconnaissance", "Shellcode", "Worms")
REFERENCE = 0.95
RECALL = 0.80
BUDGET = 5
DENOM = 10_000


def require(condition, message):
    if not condition:
        raise ValueError(message)


def measurements():
    x, y, signatures = TRAINER["load"]("training")
    with (TRAINER["INPUT"] / "UNSW_NB15_training-set.csv").open(encoding="utf-8-sig", newline="") as f:
        reader = csv.reader(f)
        column = next(reader).index("attack_cat")
        category = np.array([row[column] for row in reader])
    require(set(category) == {"Normal", *FAMILIES}, "Unexpected family labels")
    require(np.array_equal(category != "Normal", y), "Family targets disagree with binary labels")
    # Row IDs never enter the model. Map the 26-feature digest to a compact integer.
    unique, groups = np.unique(signatures, return_inverse=True)
    groups = groups.reshape(-1)
    bits = unique.view(np.uint8).reshape(-1, 32)
    # Independent digest bytes assign benign folds and development roles.
    bucket = (256 * bits[:, 0].astype(np.int32) + bits[:, 1]) % len(FAMILIES)
    role = bits[:, 2]
    return x, y.astype(bool), category, groups, bucket, role


def partition(index, truth, family, groups, bucket, role):
    held = (family == FAMILIES[index]) | (~truth & (bucket[groups] == index))
    excluded = np.zeros(len(role), dtype=bool)
    excluded[groups[held]] = True
    # Entirely remove all non-holdout rows with the same features as any holdout row.
    available = ~excluded[groups]
    positions = role[groups]
    parts = [
        np.flatnonzero(available & (positions >= 90)),                     # 166/256
        np.flatnonzero(available & (positions >= 51) & (positions < 90)), # 39/256
        np.flatnonzero(available & (positions < 51)),                     # 51/256
        np.flatnonzero(held),
    ]
    occupied = np.zeros(len(role), dtype=bool)
    for part in parts:
        require(not occupied[groups[part]].any(), "Feature group leaked between partitions")
        occupied[groups[part]] = True
        require(truth[part].any() and (~truth[part]).any(), "Empty class in partition")
    require(not np.any(available & (family == FAMILIES[index])), "Held family is in development data")
    return parts


def train(x, truth, groups, fit, calibration, balanced):
    weights = None
    if balanced:
        # Equal total influence per feature group, scaled to a mean row weight of one.
        group = groups[fit]
        weights = 1.0 / np.bincount(group)[group]
        weights /= weights.mean()
    model = HistGradientBoostingClassifier(
        max_iter=80, learning_rate=0.11, max_leaf_nodes=15, min_samples_leaf=65,
        l2_regularization=1.0, early_stopping=False, random_state=SEED,
    )
    model.fit(x[fit], truth[fit], sample_weight=weights)
    margins = model.decision_function(x[calibration]).reshape(-1, 1)
    calibrator = LogisticRegression(random_state=SEED).fit(margins, truth[calibration])

    def predict(row_ids):
        scores = model.decision_function(x[row_ids]).reshape(-1, 1)
        return calibrator.predict_proba(scores)[:, 1]
    return predict


def budget_cutoff(benign_scores):
    # Count score ties conservatively. If the next score is 1, this can abstain entirely.
    allowed = len(benign_scores) * BUDGET // DENOM
    cutoff = float(np.nextafter(np.sort(benign_scores)[::-1][allowed], np.inf))
    require(int((benign_scores >= cutoff).sum()) <= allowed, "Policy constraint violated")
    return cutoff


def ratio(num, den):
    return round(num / den, 8) if den else None


def metrics(y, calls):
    tp = int((y & calls).sum())
    tn = int((~y & ~calls).sum())
    fp = int((~y & calls).sum())
    fn = int((y & ~calls).sum())
    return {
        "n": len(y), "tp": tp, "tn": tn, "fp": fp, "fn": fn,
        "precision": ratio(tp, tp+fp),
        "recall": ratio(tp, tp+fn),
        "f1": ratio(2*tp, 2*tp+fp+fn),
        "falsePositivesPer10000Benign": ratio(fp*DENOM, tn+fp),
    }


def validate():
    x, truth, category, groups, bucket, role = measurements()
    strategies = ("reference", "recall", "policy", "balanced")
    predicted = {key: np.zeros(len(x), dtype=bool) for key in strategies}
    seen = np.zeros(len(x), dtype=bool)
    # One representative per (family, measurement vector), with Normal treated as a family.
    # Preserve conflicting labels across families instead of selecting one arbitrarily.
    unique = np.zeros(len(x), dtype=bool)
    for label in ("Normal", *FAMILIES):
        rows = np.flatnonzero(category == label)
        unique[rows[np.unique(groups[rows], return_index=True)[1]]] = True

    folds = []
    for index, name in enumerate(FAMILIES):
        fit, calibration, policy, held = partition(index, truth, category, groups, bucket, role)
        require(not seen[held].any(), "Row scored in multiple holdouts")
        seen[held] = True
        base = train(x, truth, groups, fit, calibration, balanced=False)
        balanced = train(x, truth, groups, fit, calibration, balanced=True)
        benign = policy[~truth[policy]]
        tuning_scores = base(benign)
        cutoff = budget_cutoff(tuning_scores)
        # Every decision rule is fixed before scoring the held-out rows.
        scores = base(held)
        predictions = {
            "reference": scores >= REFERENCE, "recall": scores >= RECALL,
            "policy": scores >= cutoff, "balanced": balanced(held) >= REFERENCE,
        }
        for key in strategies:
            predicted[key][held] = predictions[key]
        folds.append({
            "family": name, "fit": len(fit), "calibration": len(calibration), "policyPartition": len(policy),
            "purged": len(x)-len(held)-len(fit)-len(calibration)-len(policy),
            "policyBenign": len(benign), "policyFP": int((tuning_scores >= cutoff).sum()),
            "policyCutoff": cutoff,
            "metrics": {key: metrics(truth[held], predictions[key]) for key in strategies},
        })
        print(f"Scored fold {index+1}/{len(FAMILIES)}", flush=True)
    require(seen.all(), "Some rows were never held out")

    overall = {}
    for key in strategies:
        row_stats = metrics(truth, predicted[key])
        row_stats["macroFamilyRecall"] = round(float(np.mean([fold["metrics"][key]["recall"] for fold in folds])), 8)
        overall[key] = {"all": row_stats, "distinctWithinFamily": metrics(truth[unique], predicted[key][unique])}

    result = {
        "dataset": "UNSW-NB15 training partition only",
        "trainingSha256": TRAINER["SPLITS"]["training"][1],
        "features": TRAINER["COLUMNS"], "seed": SEED, "rows": len(x), "featureGroups": len(role),
        "versions": {"python": platform.python_version(), "sklearn": sklearn.__version__, "numpy": np.__version__},
        "design": {"holdout": "one family + one benign bucket", "identicalFeaturesAcrossPartitions": 0,
                   "referenceCutoff": REFERENCE, "recallCutoff": RECALL, "balancedCutoff": REFERENCE,
                   "policyMaxFPPer10000Benign": BUDGET},
        "overall": overall, "folds": folds,
        "scope": "Internal cross-family evaluation of fresh models. No independent environment, deployment change or test-split evaluation.",
    }
    encoded = (json.dumps(result, indent=2, allow_nan=False)+"\n").encode()
    (ROOT / "data" / "flow-validation.json").write_bytes(encoded)
    print(json.dumps(overall, indent=2))
    print("Report SHA-256", hashlib.sha256(encoded).hexdigest())


if __name__ == "__main__":
    validate()
