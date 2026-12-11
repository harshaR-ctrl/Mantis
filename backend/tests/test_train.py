import json

import joblib
import numpy as np
import pytest
from sklearn.ensemble import IsolationForest

from mantis import train
from mantis.risk import RiskEngine


@pytest.fixture
def signed_model(tmp_path):
    """A model trained into tmp_path, signed by a fresh key whose public key is pinned in tmp_path."""
    paths = {"path": tmp_path / "risk_model.joblib", "key_path": tmp_path / "signing.json", "pub_path": tmp_path / "pinned.pub"}
    info = train.train(**paths)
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
    burst = engine.assess(amount=45000, budget=50000, authorized_purpose="office equipment",
                          purpose="office equipment", recent_count=5, minutes_since_last=0.5)
    calm = engine.assess(amount=10000, budget=50000, authorized_purpose="office equipment",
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
    train.train(**other)
    engine = RiskEngine(model_path=other["path"], pubkey_path=paths["pub_path"])  # pinned key is the first one
    assert engine.model_info["source"] == "built-in" and engine.model_info["signature_verified"] is False


def test_training_refuses_a_key_that_does_not_match_the_pinned_one(signed_model, tmp_path):
    paths, _ = signed_model
    with pytest.raises(ValueError, match="pinned"):
        train.train(path=paths["path"], key_path=tmp_path / "intruder.json", pub_path=paths["pub_path"])


def test_api_reports_the_model_in_use(client):
    m = client.get("/risk/model").json()
    assert m["algorithm"] == "Isolation Forest" and m["metrics"]["test"]["recall"] >= 0.9
    assert isinstance(m["signature_verified"], bool)
