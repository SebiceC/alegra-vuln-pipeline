"""F2: solo entra lo legítimo; lo rechazado queda registrado; un registro malo no tumba el lote."""

import copy
import json

from vulnpipe.cli import main
from vulnpipe.ingest import ingest_bytes, ingest_data, ingest_file

SHA = "b" * 64


def _week1_data(data_dir):
    return json.loads((data_dir / "sample_vulns.json").read_text(encoding="utf-8"))


def test_week1_is_fully_accepted(week1):
    assert len(week1.findings) == 11
    assert week1.rejected == []
    assert week1.batch_id == "semana-1"
    assert len(week1.batch_sha256) == 64


def test_unknown_source_is_rejected_without_breaking_the_batch(data_dir, policy, patterns):
    data = _week1_data(data_dir)
    forged = copy.deepcopy(data["findings"][0])
    forged.update({"id": "forged-1", "source": "evil-scanner"})
    data["findings"].append(forged)

    result = ingest_data(data, source_sha256=SHA, policy=policy, patterns=patterns)
    assert len(result.findings) == 11
    assert [(r.finding_id, r.reason) for r in result.rejected] == [("forged-1", "source_not_allowed")]


def test_finding_without_title_is_rejected(data_dir, policy, patterns):
    data = _week1_data(data_dir)
    del data["findings"][1]["title"]
    result = ingest_data(data, source_sha256=SHA, policy=policy, patterns=patterns)
    assert len(result.findings) == 10
    assert result.rejected[0].finding_id == "vuln-002"
    assert "title" in result.rejected[0].reason


def test_duplicate_id_is_rejected(data_dir, policy, patterns):
    data = _week1_data(data_dir)
    data["findings"].append(copy.deepcopy(data["findings"][0]))
    result = ingest_data(data, source_sha256=SHA, policy=policy, patterns=patterns)
    assert [r.reason for r in result.rejected] == ["duplicate_id"]


def test_invalid_category_is_rejected_not_raised(data_dir, policy, patterns):
    data = _week1_data(data_dir)
    data["findings"][0]["category"] = "firmware"
    result = ingest_data(data, source_sha256=SHA, policy=policy, patterns=patterns)
    assert len(result.findings) == 10
    assert result.rejected[0].reason.startswith("invalid_finding")


def test_non_object_record_is_rejected(data_dir, policy, patterns):
    data = _week1_data(data_dir)
    data["findings"].append("no soy un hallazgo")
    result = ingest_data(data, source_sha256=SHA, policy=policy, patterns=patterns)
    assert result.rejected[0].reason == "invalid_finding: el registro no es un objeto"


def test_non_linux_platform_is_out_of_scope(data_dir, policy, patterns):
    data = _week1_data(data_dir)
    data["findings"][3]["package"]["distro"] = "windows-server-2022"
    result = ingest_data(data, source_sha256=SHA, policy=policy, patterns=patterns)
    assert result.rejected[0].finding_id == "vuln-004"
    assert result.rejected[0].reason.startswith("out_of_scope")


def test_hash_changes_with_a_single_byte(data_dir, policy, patterns):
    content = (data_dir / "sample_vulns.json").read_bytes()
    first = ingest_bytes(content, policy=policy, patterns=patterns)
    second = ingest_bytes(content.replace(b"9.8", b"9.9", 1), policy=policy, patterns=patterns)
    assert first.batch_sha256 != second.batch_sha256


def test_bom_is_tolerated(data_dir, policy, patterns):
    content = "﻿".encode() + (data_dir / "sample_vulns.json").read_bytes()
    assert len(ingest_bytes(content, policy=policy, patterns=patterns).findings) == 11


def test_asff_batch_is_ingested(data_dir, policy, patterns):
    result = ingest_file(data_dir / "asff/inspector_findings.json", policy=policy, patterns=patterns)
    assert result.format == "asff"
    assert len(result.findings) == 2
    assert {f.lane.value for f in result.findings} == {"os-container"}


def test_cli_ingest_reports_manipulation(data_dir, capsys):
    assert main(["ingest", str(data_dir / "sample_vulns.json")]) == 0
    out = capsys.readouterr().out
    assert "aceptados=11  rechazados=0  sospecha=2" in out
    assert "MANIPULACIÓN  vuln-003" in out and "MANIPULACIÓN  vuln-011" in out
