"""Train the AI risk model (Isolation Forest) and save it for the gateway.

    python -m mantis.train            # writes models/risk_model.joblib, .json and a signed .manifest.json

The manifest is signed (ML-DSA-65, context MANTIS/v1/model) by a model-signing key kept outside the repository
(~/.mantis/model_signing.json). Its public key is pinned in backend/config/model_signing.pub on the first run;
the gateway loads a model only if its manifest verifies under that pinned key.

The forest learns only from normal payments (it is unsupervised). Labelled unusual payments
are used to choose its tree size and score cut-off on a validation split and to report results on a test split.
Features, in order: [share of the mandate budget, earlier payments in 10 min, minutes since last].

A second Isolation Forest learns from REAL payments: the ULB "Credit Card Fraud Detection" dataset (284,807 European
card payments over two days in September 2013, 492 frauds; Worldline and the Machine Learning Group of ULB;
Open Database License). It has no account ids, so it can only teach what is unusual about a payment's amount and
time of day. Rupees are converted at a fixed INR_PER_EUR. `python -m mantis.train` downloads the file if missing
and checks its SHA3-256 fingerprint.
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

ULB_PATH = Path(os.environ.get("MANTIS_ULB_PATH", BACKEND / "data" / "ulb" / "creditcard.csv"))
ULB_URL = "https://zenodo.org/records/7395559/files/creditcard.csv?download=1"
ULB_SHA3 = "0e589d777145124dfd74b3ec1cc1d0caac4246185cedece3db70e7b38c19c075"
REAL_FEATURES = ["log_amount_eur", "hour_sin", "hour_cos"]
REAL_SAMPLE_CHOICES = (256, 1024, 4096)
INR_PER_EUR = 90.0  # shortcut: fixed rate; the real data is in euros

# SHAP: each feature's contribution, in plain words. Positive "push" means toward unusual.
PATTERN_GROUPS = {"Share of the budget": [0], "Other payments in the last 10 minutes": [1], "Time since the last payment": [2]}
REAL_GROUPS = {"Amount": [0], "Time of day": [1, 2]}  # sin and cos of the hour are one idea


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


# ---------- the real-data model: amount and time of day, learned from the ULB card payments ----------
def real_features(amount_eur, hour):
    """Hour as a position on a clock, so 23:00 and 00:00 are neighbours."""
    amount_eur, hour = np.asarray(amount_eur, dtype=float), np.asarray(hour, dtype=float)
    angle = 2 * np.pi * hour / 24
    return np.column_stack([np.log1p(amount_eur), np.sin(angle), np.cos(angle)])


def load_ulb(path):
    """(seconds since the first payment, amount in EUR, fraud label) from the ULB CSV. Only those columns are read."""
    import csv
    with open(path, newline="", encoding="utf-8") as f:
        reader = csv.reader(f)
        header = [h.strip('"') for h in next(reader)]
        if not {"Time", "Amount", "Class"} <= set(header):
            raise ValueError(f"{path} is not the ULB credit-card file (needs Time, Amount and Class columns)")
        ti, ai, ci = header.index("Time"), header.index("Amount"), header.index("Class")
        rows = np.array([(float(r[ti]), float(r[ai]), float(r[ci].strip('"'))) for r in reader])
    if not np.isfinite(rows).all() or not set(np.unique(rows[:, 2])) <= {0.0, 1.0}:
        raise ValueError(f"{path} has non-numeric values or labels other than 0/1")
    return rows[:, 0], rows[:, 1], rows[:, 2].astype(int)


def real_points(forest, amount_eur, hour, cut, threshold=60):
    return np.clip(threshold + (-forest.decision_function(real_features(amount_eur, hour)) - cut) * 250, 0, 100)


@functools.lru_cache(maxsize=2)
def _fit_real(path, size, threshold, seed):
    t, amount, label = load_ulb(path)
    hour = (t / 3600) % 24  # the file starts at midnight: its quietest hours are 1-6
    rng = np.random.default_rng(seed)
    normal, fraud = np.flatnonzero(label == 0), np.flatnonzero(label == 1)
    normal, fraud = rng.permutation(normal), rng.permutation(fraud)
    n_tr, n_val = int(len(normal) * 0.7), int(len(normal) * 0.15)
    tr, val_n, test_n = normal[:n_tr], normal[n_tr:n_tr + n_val], normal[n_tr + n_val:]
    val_f, test_f = fraud[: len(fraud) // 2], fraud[len(fraud) // 2:]

    def score(forest, idx, cut):
        flagged = real_points(forest, amount[idx], hour[idx], cut, threshold) >= threshold
        return flagged

    best = None
    for ms in REAL_SAMPLE_CHOICES:
        forest = IsolationForest(n_estimators=200, max_samples=min(ms, len(tr)), random_state=seed).fit(real_features(amount[tr], hour[tr]))
        cut = float(np.quantile(-forest.decision_function(real_features(amount[val_n], hour[val_n])), 1 - MAX_FALSE_FLAGS))
        recall = score(forest, val_f, cut).mean()
        if best is None or recall > best[2]:
            best = (ms, forest, recall, cut)
    ms, forest, _, cut = best

    def metrics(n_idx, f_idx):
        tp, fp = int(score(forest, f_idx, cut).sum()), int(score(forest, n_idx, cut).sum())
        recall = tp / len(f_idx)
        precision = tp / (tp + fp) if tp + fp else 0.0
        return {"recall": round(recall, 3), "precision": round(precision, 4), "false_positive_rate": round(fp / len(n_idx), 3),
                "lift": round(recall / (fp / len(n_idx)), 1) if fp else None}

    info = {
        "algorithm": "Isolation Forest", "features": REAL_FEATURES, "max_samples": ms, "cut": round(cut, 6), "threshold": threshold,
        "inr_per_eur": INR_PER_EUR,
        "dataset": {"name": "Credit Card Fraud Detection (ULB)", "rows": int(len(label)), "frauds": int(label.sum()),
                    "sha3_256": sha3_256_hex(Path(path).read_bytes()), "source": ULB_URL, "license": "Open Database License (ODbL) 1.0",
                    "credit": "Worldline and the Machine Learning Group of Universite Libre de Bruxelles (Dal Pozzolo et al., 2015)",
                    "looks_like": "Real European card payments over two days in September 2013. Only the amount and the time of day are used."},
        "examples": {"train": len(tr), "validation": len(val_n) + len(val_f), "test": len(test_n) + len(test_f)},
        "metrics": {"validation": metrics(val_n, val_f), "test": metrics(test_n, test_f)},
        "split": "The model learns from 70% of the real normal payments. 15% of them plus half the frauds pick its settings; "
                 "the other 15% plus the other half of the frauds give the scores shown.",
    }
    return forest, info


def fit_real(path=ULB_PATH, threshold=60, seed=SEED):
    path = Path(path)
    forest, info = _fit_real(str(path), path.stat().st_size, threshold, seed)
    return forest, copy.deepcopy(info)


def download_ulb(path=ULB_PATH):
    """Fetch the ULB file once and refuse it unless its SHA3-256 matches the known fingerprint."""
    import httpx
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".part")
    print(f"Downloading the ULB credit-card dataset (~150 MB) from {ULB_URL} ...", flush=True)
    with httpx.stream("GET", ULB_URL, follow_redirects=True, timeout=120) as r:
        r.raise_for_status()
        with open(tmp, "wb") as f:
            for chunk in r.iter_bytes():
                f.write(chunk)
    if sha3_256_hex(tmp.read_bytes()) != ULB_SHA3:
        tmp.unlink()
        raise ValueError("downloaded dataset does not match the expected SHA3-256 fingerprint; refusing to use it")
    tmp.replace(path)


# ---------- SHAP explanations ----------
def _avg_path(n):
    """Average path length of an unsuccessful search in a binary tree of n points (Liu et al., 2008)."""
    return 2 * (np.log(n - 1) + np.euler_gamma) - 2 * (n - 1) / n


def expected_path_length(forest, X):
    """What SHAP's TreeExplainer explains for an Isolation Forest: the average depth at which a payment is isolated.
    Shorter means more unusual, so a negative SHAP value pushes toward unusual."""
    return -_avg_path(forest.max_samples_) * np.log2(-forest.score_samples(X))


def points_from_path_length(forest, path_length, cut, threshold=60):
    """risk_points() computed from an average path length (e.g. SHAP's base value + contributions), without
    walking the forest again: score_samples = -2^(-E[h]/c(n)), decision = score_samples - offset_."""
    decision = -np.power(2.0, -np.asarray(path_length, dtype=float) / _avg_path(forest.max_samples_)) - forest.offset_
    return np.clip(threshold + (-decision - cut) * 250, 0, 100)


def build_explainers(models):
    import shap
    return {name: shap.TreeExplainer(models[name]) for name in ("pattern", "amount_time")}


def grouped_push(values, groups):
    """Each feature's share of the total push, signed: + toward unusual, - toward normal. Shares' sizes sum to 1."""
    raw = {k: -float(sum(values[i] for i in idx)) for k, idx in groups.items()}
    total = sum(abs(v) for v in raw.values()) or 1.0
    return {k: v / total for k, v in raw.items()}


def importance(explainer, X, groups):
    """Mean size of each feature's SHAP contribution over a sample, as shares of 1: what the model relies on most."""
    vals = explainer(X).values
    raw = {k: float(np.abs(vals[:, idx].sum(axis=1)).mean()) for k, idx in groups.items()}
    total = sum(raw.values()) or 1.0
    return {k: v / total for k, v in raw.items()}


def manifest_path(path):
    return Path(path).with_suffix(".manifest.json")


def train(path=MODEL_PATH, threshold=60, key_path=KEY_PATH, pub_path=PUB_PATH, ulb_path=ULB_PATH, explain=True):
    """Train both models, save them, and sign a manifest of the result. Refuses a signing key that differs from the
    pinned one, and refuses to run without the real dataset."""
    path, pub_path, ulb_path = Path(path), Path(pub_path), Path(ulb_path)
    pk, sk = keys.load_or_create(key_path)
    if pub_path.exists() and pub_path.read_text().strip() != crypto.b64e(pk):
        raise ValueError(f"the model-signing key {key_path} is not the key pinned in {pub_path}")
    pub_path.parent.mkdir(parents=True, exist_ok=True)
    pub_path.write_text(crypto.b64e(pk))  # first run pins it; later runs rewrite the same value

    if not ulb_path.exists():
        raise FileNotFoundError(f"real dataset not found at {ulb_path}; run `.\\mantis train`, which downloads it")
    forest, info = fit(threshold)
    real_forest, info["real_data"] = fit_real(ulb_path, threshold)
    models = {"pattern": forest, "amount_time": real_forest}
    if explain:  # building explainers takes about a minute, so it happens here, not when the gateway starts
        models["explainers"] = ex = build_explainers(models)
        rng = np.random.default_rng(SEED + 1)
        info["importance"] = importance(ex["pattern"], np.vstack([normal_payments(300, rng), unusual_payments(90, rng)]), PATTERN_GROUPS)
        t, amount, label = load_ulb(ulb_path)
        normal = np.flatnonzero(label == 0)
        idx = np.concatenate([np.flatnonzero(label == 1), rng.choice(normal, min(1000, len(normal)), replace=False)])
        info["real_data"]["importance"] = importance(ex["amount_time"], real_features(amount[idx], (t[idx] / 3600) % 24), REAL_GROUPS)
    info["explained"] = explain
    path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(models, path, compress=3)
    info["sha3_256"] = sha3_256_hex(path.read_bytes())
    path.with_suffix(".json").write_text(json.dumps(info, indent=2))
    manifest = {"model_file": path.name, "model_sha3_256": info["sha3_256"],
                "info_sha3_256": sha3_256_hex(path.with_suffix(".json").read_bytes()),
                "algorithm": info["algorithm"], "seed": info["seed"],
                "dataset_sha3_256": info["real_data"]["dataset"]["sha3_256"],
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
    models = joblib.load(path)
    if not isinstance(models, dict) or "pattern" not in models:
        raise ValueError("model file is from an older MANTIS version; run `.\\mantis train`")
    return models, json.loads(path.with_suffix(".json").read_text())


if __name__ == "__main__":
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else MODEL_PATH
    if not ULB_PATH.exists():
        download_ulb(ULB_PATH)
    info = train(out)
    t, r = info["metrics"]["test"], info["real_data"]
    print(f"Pattern model (synthetic repeat-payment data): caught {t['recall']:.0%} of unusual test payments, "
          f"wrongly flagged {t['false_positive_rate']:.1%} of normal ones.")
    rt = r["metrics"]["test"]
    print(f"Real-data model ({r['dataset']['rows']:,} real card payments, amount + time of day): caught {rt['recall']:.1%} of "
          f"held-out frauds, wrongly flagged {rt['false_positive_rate']:.1%} of normal payments ({rt['lift']}x better than chance).")
    print(f"Saved {out}, signed by the model-signing key pinned in {PUB_PATH}")
