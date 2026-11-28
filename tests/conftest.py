from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def data_dir() -> Path:
    return ROOT / "data"


@pytest.fixture
def policy_path() -> Path:
    return ROOT / "config" / "policy.yaml"
