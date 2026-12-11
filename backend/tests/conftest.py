import pytest
from fastapi.testclient import TestClient

from mantis.api import create_app


@pytest.fixture
def client(tmp_path):
    with TestClient(create_app(str(tmp_path / "api.db"))) as c:
        yield c
