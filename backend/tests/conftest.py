import os

import pytest
from fastapi.testclient import TestClient

# The real-data risk model looks at the hour of day; pin it so results never depend on when tests run.
os.environ["MANTIS_RISK_HOUR"] = "14"

from mantis.api import create_app  # noqa: E402


def write_fake_ulb(path, seed=1):
    """A small file in the ULB credit-card format: daytime, moderate normal payments; frauds at night,
    either tiny 'card test' charges or large amounts. Tests never download the real 150 MB file."""
    import numpy as np
    rng = np.random.default_rng(seed)
    header = ["Time"] + [f"V{i}" for i in range(1, 29)] + ["Amount", "Class"]
    rows = []
    for _ in range(4000):
        hour = rng.uniform(8, 22)
        rows.append((hour * 3600 + 86400 * int(rng.integers(0, 2)), float(np.exp(rng.normal(3.0, 0.8))), 0))
    for i in range(120):
        hour = rng.uniform(1, 5)
        amount = rng.uniform(0.0, 1.0) if i % 2 else rng.uniform(800, 2500)
        rows.append((hour * 3600, amount, 1))
    with open(path, "w", encoding="utf-8") as f:
        f.write(",".join(f'"{h}"' for h in header) + "\n")
        for t, amount, label in rows:
            f.write(",".join([f"{t:.0f}"] + ["0"] * 28 + [f"{amount:.2f}", f'"{label}"']) + "\n")
    return path


@pytest.fixture
def client(tmp_path):
    with TestClient(create_app(str(tmp_path / "api.db"))) as c:
        yield c
