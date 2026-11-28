"""F2/G9: cada formato se traduce a la forma del reto; lo desconocido se rechaza."""

import json

import pytest

from vulnpipe.adapters import detect_format, parse_any

SHA = "a" * 64


def test_challenge_envelope_keeps_scope(data_dir):
    data = json.loads((data_dir / "sample_vulns.json").read_text(encoding="utf-8"))
    batch = parse_any(data, source_sha256=SHA)
    assert batch.format == "challenge"
    assert batch.batch_id == "semana-1"
    assert "billing-api" in batch.scope.repos
    assert len(batch.records) == 11


def test_challenge_plain_list_has_empty_scope(data_dir):
    data = json.loads((data_dir / "sample_vulns.json").read_text(encoding="utf-8"))["findings"][:6]
    batch = parse_any(data, source_sha256=SHA)
    assert batch.batch_id == f"batch-{SHA[:12]}"
    assert not batch.scope.repos and not batch.scope.images and not batch.scope.host_groups
    assert batch.scanned_at is None  # no se inventa con la hora actual
    assert len(batch.warnings) == 2


def test_asff_is_translated_to_challenge_shape(data_dir):
    data = json.loads((data_dir / "asff/inspector_findings.json").read_text(encoding="utf-8"))
    batch = parse_any(data, source_sha256=SHA)
    assert batch.format == "asff"
    assert batch.batch_id == f"asff-{SHA[:12]}"
    assert batch.scope.images == ["company/base-node:20", "company/base-python:3.12"]

    openssl = batch.records[0]
    assert openssl["source"] == "aws-securityhub"
    assert openssl["category"] == "os"
    assert openssl["cve"] == "CVE-2026-28150"
    assert openssl["cvss"] == 7.5
    # Misma versión que vuln-004 del reto: así F3 puede consolidarlos.
    assert openssl["package"] == {"name": "openssl", "version": "3.0.15-1", "fixedVersion": "3.0.17-1"}
    assert openssl["exploitPublic"] is False
    assert openssl["asset"] == {"image": "company/base-node:20"}
    assert openssl["advisoryDescription"].startswith("Denial of service")
    assert openssl["asff"]["ProductName"] == "Inspector"  # original conservado


def test_asff_scanned_at_is_latest_update(data_dir):
    data = json.loads((data_dir / "asff/inspector_findings.json").read_text(encoding="utf-8"))
    assert parse_any(data, source_sha256=SHA).scanned_at.isoformat() == "2026-11-27T07:15:00+00:00"


@pytest.mark.parametrize("data", [{"foo": 1}, "texto", 42, {"Findings": []}])
def test_unknown_format_is_rejected(data):
    with pytest.raises(ValueError, match="formato no reconocido"):
        detect_format(data)
