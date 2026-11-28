"""F2: lo que antes fallaba en silencio ahora avisa o falla de forma visible.

A. Sin `scanned_at` no se usa la hora actual como si fuera la del escaneo.
B. Sin `scope` el lote avisa que no puede cerrar hallazgos.
C. El comando no sale en verde si no entró ningún hallazgo.
"""

import json
from datetime import UTC, datetime

import pytest

from vulnpipe.adapters import WARN_NO_SCANNED_AT, WARN_NO_SCOPE, parse_any
from vulnpipe.cli import main
from vulnpipe.ingest import ingest_bytes

SHA = "d" * 64
RECEIVED = datetime(2026, 11, 28, 12, 0, tzinfo=UTC)


@pytest.fixture
def week1_data(data_dir):
    return json.loads((data_dir / "sample_vulns.json").read_text(encoding="utf-8"))


def _write(tmp_path, data, name="lote.json"):
    path = tmp_path / name
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


class TestA_ScannedAt:
    def test_envelope_without_scanned_at_warns_and_keeps_none(self, week1_data):
        del week1_data["scanned_at"]
        batch = parse_any(week1_data, source_sha256=SHA)
        assert batch.scanned_at is None
        assert WARN_NO_SCANNED_AT in batch.warnings

    def test_misspelled_envelope_key_is_an_error(self, week1_data):
        week1_data["scaned_at"] = week1_data.pop("scanned_at")
        with pytest.raises(ValueError, match="sobre del lote inválido"):
            parse_any(week1_data, source_sha256=SHA)

    def test_clock_falls_back_to_reception_explicitly(self, week1_data, policy, patterns):
        del week1_data["scanned_at"]
        content = json.dumps(week1_data).encode()
        result = ingest_bytes(content, policy=policy, patterns=patterns, received_at=RECEIVED)
        assert result.scanned_at is None
        assert result.clock_start == RECEIVED

    def test_clock_uses_scan_time_when_known(self, data_dir, policy, patterns):
        content = (data_dir / "sample_vulns.json").read_bytes()
        result = ingest_bytes(content, policy=policy, patterns=patterns, received_at=RECEIVED)
        assert result.clock_start.isoformat() == "2026-11-27T08:00:00+00:00"
        assert result.warnings == []

    def test_same_file_same_result(self, data_dir, policy, patterns):
        content = (data_dir / "sample_vulns.json").read_bytes()
        first = ingest_bytes(content, policy=policy, patterns=patterns, received_at=RECEIVED)
        second = ingest_bytes(content, policy=policy, patterns=patterns, received_at=RECEIVED)
        assert first == second


class TestB_Scope:
    @pytest.mark.parametrize("scope", [None, {}, {"repos": [], "images": [], "host_groups": []}])
    def test_missing_or_empty_scope_warns(self, week1_data, scope):
        if scope is None:
            del week1_data["scope"]
        else:
            week1_data["scope"] = scope
        assert WARN_NO_SCOPE in parse_any(week1_data, source_sha256=SHA).warnings

    def test_misspelled_scope_key_is_an_error(self, week1_data):
        week1_data["scope"] = {"repo": ["billing-api"]}
        with pytest.raises(ValueError, match="sobre del lote inválido"):
            parse_any(week1_data, source_sha256=SHA)


class TestC_ExitCodes:
    def test_ok_batch_exits_0(self, data_dir, capsys):
        assert main(["ingest", str(data_dir / "sample_vulns.json")]) == 0
        assert "AVISO" not in capsys.readouterr().out

    def test_partial_rejection_exits_0_and_is_printed(self, tmp_path, week1_data, capsys):
        week1_data["findings"][0]["source"] = "evil-scanner"
        assert main(["ingest", str(_write(tmp_path, week1_data))]) == 0
        assert "RECHAZADO     vuln-001  evil-scanner  source_not_allowed" in capsys.readouterr().out

    def test_partial_rejection_with_strict_exits_1(self, tmp_path, week1_data):
        week1_data["findings"][0]["source"] = "evil-scanner"
        assert main(["ingest", "--strict", str(_write(tmp_path, week1_data))]) == 1

    def test_nothing_accepted_exits_2(self, tmp_path, week1_data, capsys):
        for finding in week1_data["findings"]:
            finding["source"] = "evil-scanner"
        assert main(["ingest", str(_write(tmp_path, week1_data))]) == 2
        assert "ningún hallazgo aceptado de 11 registros" in capsys.readouterr().out

    def test_empty_batch_is_not_a_failure(self, tmp_path, week1_data):
        week1_data["findings"] = []
        assert main(["ingest", str(_write(tmp_path, week1_data))]) == 0

    def test_invalid_envelope_exits_1_without_traceback(self, tmp_path, week1_data, capsys):
        week1_data["scaned_at"] = "2026-11-27T08:00:00Z"
        assert main(["ingest", str(_write(tmp_path, week1_data))]) == 1
        assert "lote inválido" in capsys.readouterr().out

    def test_non_json_file_exits_1(self, tmp_path, capsys):
        path = tmp_path / "roto.json"
        path.write_text("{ esto no es json", encoding="utf-8")
        assert main(["ingest", str(path)]) == 1
        assert "no es JSON válido" in capsys.readouterr().out

    def test_plain_list_prints_both_warnings(self, tmp_path, week1_data, capsys):
        assert main(["ingest", str(_write(tmp_path, week1_data["findings"]))]) == 0
        out = capsys.readouterr().out
        assert out.count("AVISO") == 2
