"""Train the AI risk model (Isolation Forest) and save it for the gateway.

    python -m mantis.train            # writes models/risk_model.joblib + .json

The forest learns only from normal payments (it is unsupervised). Labelled unusual payments
are used to choose its tree size and score cut-off on a validation split and to report results on a test split.
Features, in order: [share of the mandate budget, earlier payments in 10 min, minutes since last].
"""
import json
import sys
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest

from .crypto import sha3_256_hex

MODEL_PATH = Path(__file__).resolve().parent.parent / "models" / "risk_model.joblib"
FEATURES = ["budget_share", "recent_transactions", "minutes_since_last"]
SAMPLE_CHOICES = (256, 512, 1024, 2000)  # trees see more normal data -> sharper edge
SEED = 7
MAX_FALSE_FLAGS = 0.03


def normal_payments(n, rng):
    """Moderate amounts, rarely more than one recent payment, long gaps (or none today)."""
    share = rng.beta(2, 6, n).clip(0.02, 0.7)  # most payments use a small share of the budget
    recent = rng.poisson(0.3, n).clip(0, 2)
    gap = np.where(rng.random(n) < 0.3, 1440, rng.uniform(30, 1440, n))
    return np.column_stack([share, recent, gap])


def unusual_payments(n, rng):
    """Budget drains, bursts of small payments, and rapid repeats."""
    k = n // 3
    drain = np.column_stack([rng.uniform(0.75, 1.0, k), rng.integers(0, 2, k), rng.uniform(30, 1440, k)])
    burst = np.column_stack([rng.uniform(0.05, 0.4, k), rng.integers(3, 9, k), rng.uniform(0, 5, k)])
    rapid = np.column_stack([rng.uniform(0.3, 0.7, n - 2 * k), rng.integers(1, 4, n - 2 * k), rng.uniform(0, 3, n - 2 * k)])
    return np.vstack([drain, burst, rapid])


def risk_points(forest, X, cut, threshold=60):
    """The 0-100 model score the gateway uses: exactly `threshold` at the learned cut-off."""
    return np.clip(threshold + (-forest.decision_function(X) - cut) * 250, 0, 100)


def best_cut(forest, normal, unusual):
    """The raw anomaly cut-off that catches the most unusual payments while wrongly flagging
    at most MAX_FALSE_FLAGS of normal ones (a false flag puts a normal payment on hold)."""
    raw = -forest.decision_function(normal)
    cut = float(np.quantile(raw, 1 - MAX_FALSE_FLAGS))
    return cut


def evaluate(forest, normal, unusual, cut, threshold=60):
    flagged_unusual = risk_points(forest, unusual, cut, threshold) >= threshold
    flagged_normal = risk_points(forest, normal, cut, threshold) >= threshold
    tp, fp = int(flagged_unusual.sum()), int(flagged_normal.sum())
    recall = tp / len(unusual)
    precision = tp / (tp + fp) if tp + fp else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"recall": round(recall, 3), "precision": round(precision, 3), "f1": round(f1, 3),
            "false_positive_rate": round(fp / len(normal), 3)}


def fit(threshold=60, seed=SEED):
    """Train, pick contamination on validation, report on test. Returns (forest, info)."""
    rng = np.random.default_rng(seed)
    train_x = normal_payments(2000, rng)
    val_n, val_u = normal_payments(500, rng), unusual_payments(150, rng)
    test_n, test_u = normal_payments(500, rng), unusual_payments(150, rng)

    best = None
    for c in SAMPLE_CHOICES:
        forest = IsolationForest(n_estimators=300, max_samples=c, random_state=seed).fit(train_x)
        cut = best_cut(forest, val_n, val_u)
        val = evaluate(forest, val_n, val_u, cut, threshold)
        if best is None or val["recall"] > best[2]["recall"]:
            best = (c, forest, val, cut)
    samples, forest, val, cut = best
    info = {
        "algorithm": "Isolation Forest", "features": FEATURES, "max_samples": samples, "threshold": threshold, "cut": round(cut, 6),
        "examples": {"train": len(train_x), "validation": len(val_n) + len(val_u), "test": len(test_n) + len(test_u)},
        "metrics": {"validation": val, "test": evaluate(forest, test_n, test_u, cut, threshold)},
        "seed": seed,
        "data": [
            {"name": "Normal payments", "count": len(train_x) + len(val_n) + len(test_n), "label": "normal",
             "looks_like": "Mostly small payments (about a quarter of the budget, never over 70%), at most 2 others in the last 10 minutes, "
                           "and at least 30 minutes since the last one (30% are the first payment of the day)."},
            {"name": "Budget drain", "count": 100, "label": "unusual",
             "looks_like": "One payment that uses 75-100% of the whole budget."},
            {"name": "Burst of small payments", "count": 100, "label": "unusual",
             "looks_like": "3-8 payments in 10 minutes, each under 40% of the budget, seconds apart."},
            {"name": "Rapid repeat", "count": 100, "label": "unusual",
             "looks_like": "A medium payment 0-3 minutes after 1-3 others."},
        ],
        "split": "The model learns only from 2,000 normal payments. A validation set (500 normal + 150 unusual) picks its settings; "
                 "a separate test set (500 normal + 150 unusual) gives the scores shown.",
        "generated": "All examples are synthetic, generated from a fixed random seed, so every training run is identical.",
    }
    return forest, info


def train(path=MODEL_PATH, threshold=60):
    path = Path(path)
    forest, info = fit(threshold)
    path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(forest, path, compress=3)
    info["sha3_256"] = sha3_256_hex(path.read_bytes())
    path.with_suffix(".json").write_text(json.dumps(info, indent=2))
    return info


def load(path=MODEL_PATH):
    """Return (forest, info) from disk, or raise ValueError. The file's SHA3-256 must match its
    metadata before it is unpickled. shortcut: the hash sits next to the file, so this catches
    corruption, not a deliberate swap; sign the metadata with ML-DSA if models ever come from elsewhere."""
    path = Path(path)
    meta = path.with_suffix(".json")
    if not path.exists() or not meta.exists():
        raise ValueError("no trained model file")
    info = json.loads(meta.read_text())
    if sha3_256_hex(path.read_bytes()) != info.get("sha3_256"):
        raise ValueError("model file fingerprint does not match its metadata")
    return joblib.load(path), info


if __name__ == "__main__":
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else MODEL_PATH
    info = train(out)
    t = info["metrics"]["test"]
    print(f"Trained {info['algorithm']} on {info['examples']['train']} normal payments (trees of {info['max_samples']} samples).")
    print(f"Test set: caught {t['recall']:.0%} of unusual payments, wrongly flagged {t['false_positive_rate']:.1%} of normal ones.")
    print(f"Saved {out}")
