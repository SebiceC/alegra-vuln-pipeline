from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def data_dir() -> Path:
    return ROOT / "data"


@pytest.fixture
def policy_path() -> Path:
    return ROOT / "config" / "policy.yaml"


@pytest.fixture
def policy(policy_path):
    from vulnpipe.policy import load_policy

    return load_policy(policy_path).policy


@pytest.fixture
def patterns():
    from vulnpipe.guard import load_patterns

    return load_patterns()


@pytest.fixture
def week1(data_dir, policy, patterns):
    from vulnpipe.ingest import ingest_file

    return ingest_file(data_dir / "sample_vulns.json", policy=policy, patterns=patterns)


@pytest.fixture
def by_id(week1):
    return {f.id: f for f in week1.findings}


@pytest.fixture
def inventory(data_dir):
    from vulnpipe.loaders import load_inventory

    return load_inventory(data_dir / "inventory.json")


@pytest.fixture
def intel(data_dir):
    from vulnpipe.enrich import MockProvider
    from vulnpipe.loaders import load_threat_intel

    return MockProvider(load_threat_intel(data_dir / "mock_threat_intel.json"))


@pytest.fixture
def ingest_week(data_dir, policy, patterns):
    """Ingiere un lote con un `received_at` fijo para que los resultados sean reproducibles."""
    from datetime import UTC, datetime

    from vulnpipe.ingest import ingest_file

    def _ingest(name: str):
        return ingest_file(
            data_dir / name, policy=policy, patterns=patterns, received_at=datetime(2026, 11, 28, tzinfo=UTC)
        )

    return _ingest


@pytest.fixture
def decisions_week1(ingest_week, inventory, intel, policy):
    from vulnpipe.verify import verify

    return verify(ingest_week("sample_vulns.json"), inventory=inventory, intel_provider=intel, policy=policy)
