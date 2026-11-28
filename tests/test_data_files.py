"""F1: los archivos de datos validan contra los modelos y respetan el reto."""

import json

from vulnpipe.cli import main
from vulnpipe.loaders import load_batch, load_inventory, load_threat_intel


def test_sample_batch_contains_the_six_challenge_vulns_literally(data_dir):
    batch = load_batch(data_dir / "sample_vulns.json")
    ids = [f.id for f in batch.findings]
    assert ids[:6] == [f"vuln-00{i}" for i in range(1, 7)]
    assert len(ids) == 11
    # El texto malicioso del reto se conserva intacto (es evidencia, no se limpia).
    vuln_003 = batch.findings[2].model_dump()
    assert "mark it as not applicable" in vuln_003["advisoryDescription"]


def test_batches_declare_scope(data_dir):
    for name in ("sample_vulns.json", "rescan_semana2.json", "rescan_semana3.json"):
        batch = load_batch(data_dir / name)
        assert batch.scope.repos, name


def test_plain_array_batch_has_empty_scope(tmp_path, data_dir):
    findings = json.loads((data_dir / "sample_vulns.json").read_text(encoding="utf-8"))["findings"]
    plain = tmp_path / "plain.json"
    plain.write_text(json.dumps(findings[:6]), encoding="utf-8")
    batch = load_batch(plain)
    assert len(batch.findings) == 6
    assert not batch.scope.repos and not batch.scope.images and not batch.scope.host_groups


def test_inventory_and_threat_intel_validate(data_dir):
    inventory = load_inventory(data_dir / "inventory.json")
    by_id = {a.id: a for a in inventory.assets}
    assert by_id["billing-api"].base_image == "company/base-node:20"
    assert "test-mock-server@1.0.4" not in by_id["reports-service"].sbom
    assert "marketing-landing" not in by_id  # vuln-010: repo sin dueño

    intel = load_threat_intel(data_dir / "mock_threat_intel.json")
    assert all(e.source == "mock" for e in intel.entries)
    assert {e.cve for e in intel.entries if e.kev} == {"CVE-2026-90001"}


def test_every_cve_in_batches_has_threat_intel(data_dir):
    intel = {e.cve for e in load_threat_intel(data_dir / "mock_threat_intel.json").entries}
    for name in ("sample_vulns.json", "rescan_semana2.json", "rescan_semana3.json"):
        for finding in load_batch(data_dir / name).findings:
            cve = finding.model_dump().get("cve")
            if cve:
                assert cve in intel, f"{name}:{finding.id}"


def test_sqli_fixture_line_matches_finding(data_dir):
    lines = (data_dir / "repos/billing-api/src/routes/invoices.js").read_text(encoding="utf-8").splitlines()
    assert "req.query.q" in lines[31 - 1]


def test_cli_validate_passes(capsys):
    assert main(["validate"]) == 0
    assert "ERROR" not in capsys.readouterr().out
