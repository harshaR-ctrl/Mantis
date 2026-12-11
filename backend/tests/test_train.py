import json

import joblib
import numpy as np
import pytest
from sklearn.ensemble import IsolationForest

from tests.conftest import write_fake_ulb
from mantis import train
from mantis.risk import RiskEngine, risk_hour


@pytest.fixture
def ulb(tmp_path):
    return write_fake_ulb(tmp_path / "creditcard.csv")


@pytest.fixture
def signed_model(tmp_path, ulb):
    """A model trained into tmp_path, signed by a fresh key whose public key is pinned in tmp_path."""
    paths = {"path": tmp_path / "risk_model.joblib", "key_path": tmp_path / "signing.json", "pub_path": tmp_path / "pinned.pub"}
    info = train.train(**paths, ulb_path=ulb, explain=False)
    return paths, info


def _engine(paths):
    return RiskEngine(model_path=paths["path"], pubkey_path=paths["pub_path"])


def test_training_catches_held_out_attacks_without_flagging_normal(signed_model):
    _, info = signed_model
    test = info["metrics"]["test"]
    assert test["recall"] >= 0.9  # unusual payments it flags
    assert test["false_positive_rate"] <= 0.05  # normal payments it wrongly flags
    assert info["examples"]["train"] > 0


def test_engine_loads_the_signed_model(signed_model):
    engine = _engine(signed_model[0])
    assert engine.model_info["source"] == "trained" and engine.model_info["signature_verified"] is True
    burst = engine.assess(amount=4_500_000, budget=5_000_000, authorized_purpose="office equipment",
                          purpose="office equipment", recent_count=5, minutes_since_last=0.5)
    calm = engine.assess(amount=200_000, budget=5_000_000, authorized_purpose="office equipment",  # Rs 2,000 of Rs 50,000
                         purpose="office equipment", recent_count=0, minutes_since_last=None)
    assert "ANOMALOUS_PATTERN" in burst["reasons"] and calm["reasons"] == []


def test_swapped_model_file_is_not_loaded(signed_model):
    paths, _ = signed_model
    joblib.dump(IsolationForest(n_estimators=5, random_state=1).fit(np.zeros((10, 3))), paths["path"])
    engine = _engine(paths)
    assert engine.model_info["source"] == "built-in" and engine.model_info["signature_verified"] is False
    assert "fingerprint" in engine.model_info["note"]


def test_edited_manifest_is_not_loaded(signed_model):
    paths, _ = signed_model
    manifest_path = train.manifest_path(paths["path"])
    manifest = json.loads(manifest_path.read_text())
    manifest["manifest"]["created_at"] = "2020-01-01T00:00:00Z"
    manifest_path.write_text(json.dumps(manifest))
    engine = _engine(paths)
    assert engine.model_info["source"] == "built-in" and "signature" in engine.model_info["note"]


def test_manifest_signed_by_another_key_is_not_loaded(signed_model, tmp_path):
    paths, _ = signed_model
    other = {"path": tmp_path / "other" / "risk_model.joblib", "key_path": tmp_path / "other.json", "pub_path": tmp_path / "other.pub"}
    train.train(**other, ulb_path=write_fake_ulb(tmp_path / "other.csv"), explain=False)
    engine = RiskEngine(model_path=other["path"], pubkey_path=paths["pub_path"])  # pinned key is the first one
    assert engine.model_info["source"] == "built-in" and engine.model_info["signature_verified"] is False


def test_training_refuses_a_key_that_does_not_match_the_pinned_one(signed_model, tmp_path):
    paths, _ = signed_model
    with pytest.raises(ValueError, match="pinned"):
        train.train(path=paths["path"], key_path=tmp_path / "intruder.json", pub_path=paths["pub_path"], ulb_path=paths["path"])


def test_real_data_model_is_trained_tested_and_fingerprinted(signed_model, ulb):
    real = signed_model[1]["real_data"]
    assert real["dataset"]["rows"] == 4120 and real["dataset"]["frauds"] == 120
    assert real["dataset"]["sha3_256"] == train.sha3_256_hex(ulb.read_bytes())
    assert real["metrics"]["test"]["recall"] >= 0.5 and real["metrics"]["test"]["false_positive_rate"] <= 0.05
    assert real["features"] == ["log_amount_eur", "hour_sin", "hour_cos"]


def test_real_data_model_flags_large_night_payments_not_ordinary_daytime_ones(signed_model):
    engine = _engine(signed_model[0])
    base = dict(budget=5_000_000, authorized_purpose="office equipment", purpose="office equipment",
                recent_count=0, minutes_since_last=None)
    night = engine.assess(amount=2_000_000 * 1, hour=3, **base)  # Rs 20,000 at 3 a.m.
    day = engine.assess(amount=200_000, hour=14, **base)  # Rs 2,000 at 2 p.m.
    assert "UNUSUAL_AMOUNT_FOR_TIME" in night["reasons"] and night["signals"]["amount_time_anomaly"] >= 60
    assert day["reasons"] == [] and day["signals"]["amount_time_anomaly"] < 60


def test_training_needs_the_dataset_file(tmp_path):
    with pytest.raises(FileNotFoundError, match="mantis train"):
        train.train(path=tmp_path / "m.joblib", key_path=tmp_path / "k.json", pub_path=tmp_path / "p.pub",
                    ulb_path=tmp_path / "missing.csv")


def test_risk_hour_can_be_pinned_for_repeatable_runs(monkeypatch):
    monkeypatch.setenv("MANTIS_RISK_HOUR", "3")
    assert risk_hour() == 3
    monkeypatch.delenv("MANTIS_RISK_HOUR")
    assert 0 <= risk_hour() < 24


def test_api_reports_the_model_in_use(client):
    m = client.get("/risk/model").json()
    assert m["algorithm"] == "Isolation Forest" and m["metrics"]["test"]["recall"] >= 0.9
    assert isinstance(m["signature_verified"], bool)


# ---------- SHAP explanations (built at training time, stored in the signed model file) ----------
@pytest.fixture(scope="module")
def explained(tmp_path_factory):
    d = tmp_path_factory.mktemp("shap")
    paths = {"path": d / "risk_model.joblib", "key_path": d / "signing.json", "pub_path": d / "pinned.pub"}
    info = train.train(**paths, ulb_path=write_fake_ulb(d / "creditcard.csv"), explain=True)
    return RiskEngine(model_path=paths["path"], pubkey_path=paths["pub_path"]), info


def _factors(result, model):
    m = next(x for x in result["explanation"]["models"] if x["model"] == model)
    return {f["feature"]: f for f in m["factors"]}


def test_shap_explains_the_repeat_payment_score(explained):
    engine, _ = explained
    burst = engine.assess(amount=1_000_000, budget=5_000_000, authorized_purpose="office equipment", purpose="office equipment",
                          recent_count=6, minutes_since_last=0.5, hour=14)
    assert burst["explanation"]["method"].startswith("SHAP")
    f = _factors(burst, "repeat-payment model")
    assert set(f) == {"Share of the budget", "Other payments in the last 10 minutes", "Time since the last payment"}
    assert f["Other payments in the last 10 minutes"]["push"] > 0  # pushed toward unusual
    assert abs(sum(abs(x["push"]) for x in f.values()) - 1) < 1e-6


def test_shap_explains_the_real_data_score(explained):
    engine, _ = explained
    base = dict(budget=5_000_000, authorized_purpose="office equipment", purpose="office equipment", recent_count=0,
                minutes_since_last=None)
    night = _factors(engine.assess(amount=2_000_000, hour=3, **base), "real-data model")
    assert set(night) == {"Amount", "Time of day"} and night["Time of day"]["value"] == "03:00"
    assert night["Amount"]["push"] + night["Time of day"]["push"] > 0
    day = _factors(engine.assess(amount=200_000, hour=14, **base), "real-data model")
    assert day["Amount"]["push"] + day["Time of day"]["push"] < 0  # an ordinary daytime payment looks normal


def test_shap_values_add_up_to_the_forests_path_length(explained):
    engine, _ = explained
    x = np.array([[0.9, 5, 0.5]])
    sv = engine.explainers["pattern"](x)
    path_length = sv.base_values[0] + sv.values[0].sum()
    assert abs(path_length - train.expected_path_length(engine.forest, x)[0]) < 1e-3


def test_training_records_what_each_model_relies_on(explained):
    _, info = explained
    for imp in (info["importance"], info["real_data"]["importance"]):
        assert abs(sum(imp.values()) - 1) < 1e-6 and all(v >= 0 for v in imp.values())
    assert set(info["real_data"]["importance"]) == {"Amount", "Time of day"}


def test_a_model_file_without_explainers_still_scores(signed_model):
    result = _engine(signed_model[0]).assess(amount=200_000, budget=5_000_000, authorized_purpose="a", purpose="a",
                                             recent_count=0, minutes_since_last=None, hour=14)
    assert result["explanation"] is None and result["score"] is not None


def test_scoring_from_shap_path_lengths_matches_the_forest(explained):
    engine, info = explained
    x = np.array([[0.9, 5, 0.5], [0.1, 0, 1440.0], [0.5, 1, 3.0]])
    sv = engine.explainers["pattern"](x)
    fast = train.points_from_path_length(engine.forest, sv.base_values + sv.values.sum(axis=1), info["cut"])
    assert np.allclose(fast, train.risk_points(engine.forest, x, info["cut"]), atol=0.05)
