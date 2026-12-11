"""Train the AI risk model (Isolation Forest) and save it for the gateway.

    python -m mantis.train            # writes models/risk_model.joblib, .json and a signed .manifest.json

The manifest is signed (ML-DSA-65, context MANTIS/v1/model) by a model-signing key kept outside the repository
(~/.mantis/model_signing.json). Its public key is pinned in backend/config/model_signing.pub on the first run;
the gateway loads a model only if its manifest verifies under that pinned key.

The forest learns only from normal payments (it is unsupervised). Labelled unusual payments
are used to choose its tree size and score cut-off on a validation split and to report results on a test split.
Features, in order: [share of the mandate budget, earlier payments in 10 min, minutes since last].
"""
import copy
import functools
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest

from . import crypto, keys
from .crypto import sha3_256_hex
from .models import CTX_MODEL

BACKEND = Path(__file__).resolve().parent.parent
MODEL_PATH = BACKEND / "models" / "risk_model.joblib"
KEY_PATH = Path(os.environ.get("MANTIS_MODEL_KEY_PATH", Path.home() / ".mantis" / "model_signing.json"))
PUB_PATH = Path(os.environ.get("MANTIS_MODEL_PUBKEY_PATH", BACKEND / "config" / "model_signing.pub"))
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
    """Train, pick tree size and cut-off on validation, report on test. Returns (forest, info).
    Deterministic, so the result is cached: a gateway without a signed model file trains only once per process."""
    forest, info = _fit(threshold, seed)
    return forest, copy.deepcopy(info)


@functools.lru_cache(maxsize=4)
def _fit(threshold, seed):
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


def manifest_path(path):
    return Path(path).with_suffix(".manifest.json")


def train(path=MODEL_PATH, threshold=60, key_path=KEY_PATH, pub_path=PUB_PATH):
    """Train, save, and sign a manifest of the result. Refuses a signing key that differs from the pinned one."""
    path, pub_path = Path(path), Path(pub_path)
    pk, sk = keys.load_or_create(key_path)
    if pub_path.exists() and pub_path.read_text().strip() != crypto.b64e(pk):
        raise ValueError(f"the model-signing key {key_path} is not the key pinned in {pub_path}")
    pub_path.parent.mkdir(parents=True, exist_ok=True)
    pub_path.write_text(crypto.b64e(pk))  # first run pins it; later runs rewrite the same value

    forest, info = fit(threshold)
    path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(forest, path, compress=3)
    info["sha3_256"] = sha3_256_hex(path.read_bytes())
    path.with_suffix(".json").write_text(json.dumps(info, indent=2))
    manifest = {"model_file": path.name, "model_sha3_256": info["sha3_256"],
                "info_sha3_256": sha3_256_hex(path.with_suffix(".json").read_bytes()),
                "algorithm": info["algorithm"], "seed": info["seed"],
                "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    sig = crypto.get_backend().sign(sk, crypto.canonical_bytes(manifest), CTX_MODEL)
    manifest_path(path).write_text(json.dumps({"manifest": manifest, "signer_key_sha3": sha3_256_hex(pk),
                                               "signature": crypto.b64e(sig)}, indent=2))
    return info


def load(path=MODEL_PATH, pub_path=PUB_PATH):
    """Return (forest, info), or raise ValueError. Nothing is unpickled until the manifest's ML-DSA-65 signature
    verifies under the pinned public key and the model and info files match the fingerprints it signs."""
    path, pub_path = Path(path), Path(pub_path)
    if not pub_path.exists():
        raise ValueError("no pinned model-signing key")
    if not path.exists() or not manifest_path(path).exists() or not path.with_suffix(".json").exists():
        raise ValueError("no signed model files")
    signed = json.loads(manifest_path(path).read_text())
    try:
        ok = crypto.get_backend().verify(crypto.b64d(pub_path.read_text().strip()), crypto.canonical_bytes(signed["manifest"]),
                                         crypto.b64d(signed["signature"]), CTX_MODEL)
    except (KeyError, TypeError, crypto.CryptoError):
        ok = False
    if not ok:
        raise ValueError("model manifest signature does not match the pinned key")
    m = signed["manifest"]
    if sha3_256_hex(path.read_bytes()) != m.get("model_sha3_256"):
        raise ValueError("model file fingerprint does not match the signed manifest")
    if sha3_256_hex(path.with_suffix(".json").read_bytes()) != m.get("info_sha3_256"):
        raise ValueError("model info fingerprint does not match the signed manifest")
    return joblib.load(path), json.loads(path.with_suffix(".json").read_text())


if __name__ == "__main__":
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else MODEL_PATH
    info = train(out)
    t = info["metrics"]["test"]
    print(f"Trained {info['algorithm']} on {info['examples']['train']} normal payments (trees of {info['max_samples']} samples).")
    print(f"Test set: caught {t['recall']:.0%} of unusual payments, wrongly flagged {t['false_positive_rate']:.1%} of normal ones.")
    print(f"Saved {out}, signed by the model-signing key pinned in {PUB_PATH}")
