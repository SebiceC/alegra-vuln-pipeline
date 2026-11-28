"""F3: la verificación de la semana 1 produce exactamente tests/golden/semana1.json."""

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

GOLDEN = json.loads((Path(__file__).parent / "golden" / "semana1.json").read_text(encoding="utf-8"))["groups"]


@pytest.fixture
def by_findings(decisions_week1):
    return {tuple(d.finding_ids): d for d in decisions_week1}


def test_ten_groups(decisions_week1):
    assert len(decisions_week1) == 10
    assert sorted(tuple(g["findings"]) for g in GOLDEN) == sorted(
        tuple(d.finding_ids) for d in decisions_week1
    )


@pytest.mark.parametrize("expected", GOLDEN, ids=lambda g: "+".join(g["findings"]))
def test_group_matches_golden(expected, by_findings):
    d = by_findings[tuple(expected["findings"])]
    ssvc = expected["ssvc"]
    inputs = d.ssvc.inputs

    assert d.lane.value == expected["lane"]
    assert d.owner == expected["owner"]
    assert inputs.exploitation.value == ssvc["exploitation"]
    assert inputs.automatable.value == ssvc["automatable"]
    assert inputs.technical_impact.value == ssvc["technical_impact"]
    assert inputs.mission_prevalence.value == ssvc["mission_prevalence"]
    assert inputs.public_wellbeing.value == ssvc["public_wellbeing"]
    assert d.ssvc.mission_wellbeing.value == ssvc["mission_wellbeing"]
    assert d.ssvc.decision.value == ssvc["decision"]
    assert d.ssvc.table_row == ssvc["row"]
    assert d.deadline_basis == expected["deadline_basis"]
    assert d.due_dates["fix"].isoformat() == expected["due_fix"]
    assert d.forensic_triage_required is expected["forensic_triage"]
    assert d.vex.status.value == expected["vex"]
    assert d.autonomy_level.value == expected["autonomy"]
    assert d.manipulation_suspected is expected["manipulation"]

    if "vex_justification" in expected:
        assert d.vex.justification.value == expected["vex_justification"]
        assert d.vex.verified_by == expected["vex_verified_by"]
    if "root_cause" in expected:
        assert d.root_cause == expected["root_cause"]
    if "inherited" in expected:
        assert d.inherited == expected["inherited"]
    if "clock_start" in expected:
        assert d.clock_start.isoformat() == expected["clock_start"]
    if expected.get("overdue_on_arrival"):
        assert d.due_dates["fix"] < datetime(2026, 11, 27, 8, tzinfo=UTC)  # vence antes del escaneo
    if expected.get("no_fix_available"):
        assert "no_fix_available" in d.human_required_reasons
        assert d.mitigation is not None


def test_order_is_by_urgency(decisions_week1):
    ranks = [d.ssvc.decision.rank for d in decisions_week1]
    assert ranks == sorted(ranks, reverse=True)
    assert decisions_week1[0].finding_ids == ["vuln-008"]  # Act primero
