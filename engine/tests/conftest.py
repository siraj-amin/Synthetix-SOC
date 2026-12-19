import json
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ENGINE_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = ENGINE_DIR.parent
SAMPLES = REPO_ROOT / "samples"
sys.path.insert(0, str(ENGINE_DIR))

from app.main import create_app  # noqa: E402

TOKEN = "test-token-123"


def load_sample(name: str) -> dict:
    return json.loads((SAMPLES / name).read_text(encoding="utf-8"))


@pytest.fixture
def bruteforce_alert() -> dict:
    return load_sample("wazuh_alert_40112_bruteforce_success.json")


@pytest.fixture
def fim_alert() -> dict:
    return load_sample("wazuh_alert_550_fim_defacement.json")


@pytest.fixture
def client(tmp_path) -> TestClient:
    app = create_app(database_url=f"sqlite:///{tmp_path / 'test.db'}", ingest_token=TOKEN)
    return TestClient(app)
