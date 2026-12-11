from mantis import train
from mantis.risk import RiskEngine


def test_training_catches_held_out_attacks_without_flagging_normal(tmp_path):
    info = train.train(tmp_path / "risk_model.joblib")
    test = info["metrics"]["test"]
    assert test["recall"] >= 0.9  # unusual payments it flags
    assert test["false_positive_rate"] <= 0.05  # normal payments it wrongly flags
    assert info["examples"]["train"] > 0 and (tmp_path / "risk_model.joblib").exists()


def test_engine_loads_the_trained_model(tmp_path):
    path = tmp_path / "risk_model.joblib"
    train.train(path)
    engine = RiskEngine(model_path=path)
    assert engine.model_info["source"] == "trained"
    burst = engine.assess(amount=45000, budget=50000, authorized_purpose="office equipment",
                          purpose="office equipment", recent_count=5, minutes_since_last=0.5)
    calm = engine.assess(amount=10000, budget=50000, authorized_purpose="office equipment",
                         purpose="office equipment", recent_count=0, minutes_since_last=None)
    assert "ANOMALOUS_PATTERN" in burst["reasons"] and calm["reasons"] == []


def test_tampered_model_file_is_not_loaded(tmp_path):
    path = tmp_path / "risk_model.joblib"
    train.train(path)
    path.write_bytes(path.read_bytes() + b"x")
    engine = RiskEngine(model_path=path)
    assert engine.model_info["source"] == "built-in"
    assert "fingerprint" in engine.model_info["note"]


def test_api_reports_the_model_in_use(client):
    m = client.get("/risk/model").json()
    assert m["algorithm"] == "Isolation Forest" and m["metrics"]["test"]["recall"] >= 0.9
