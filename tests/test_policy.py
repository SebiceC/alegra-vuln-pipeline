"""F1/G6: la política se valida, se versiona y no puede ser incoherente."""

import pytest
import yaml
from pydantic import ValidationError

from vulnpipe.models import MissionPrevalence, SsvcDecision
from vulnpipe.policy import load_policy


def test_policy_loads_with_stable_version(policy_path):
    first = load_policy(policy_path)
    second = load_policy(policy_path)
    assert first.version == second.version and len(first.version) == 12
    assert first.policy.deadlines[SsvcDecision.ACT].fix_hours == 72
    assert first.policy.mission_by_function["billing"] is MissionPrevalence.ESSENTIAL


def _write(tmp_path, policy_path, mutate):
    raw = yaml.safe_load(policy_path.read_text(encoding="utf-8"))
    mutate(raw)
    path = tmp_path / "policy.yaml"
    path.write_text(yaml.safe_dump(raw), encoding="utf-8")
    return path


def test_changing_a_deadline_changes_the_version(tmp_path, policy_path):
    def mutate(raw):
        raw["deadlines"]["attend"]["fix_hours"] = 120

    changed = load_policy(_write(tmp_path, policy_path, mutate))
    assert changed.version != load_policy(policy_path).version


def test_missing_decision_deadline_is_rejected(tmp_path, policy_path):
    with pytest.raises(ValidationError, match="faltan plazos"):
        load_policy(_write(tmp_path, policy_path, lambda raw: raw["deadlines"].pop("act")))


def test_incoherent_deadlines_are_rejected(tmp_path, policy_path):
    def mutate(raw):
        raw["deadlines"]["act"]["fix_hours"] = 5000  # Act con más tiempo que Track

    with pytest.raises(ValidationError, match="más cortos"):
        load_policy(_write(tmp_path, policy_path, mutate))


def test_unknown_keys_are_rejected(tmp_path, policy_path):
    with pytest.raises(ValidationError):
        load_policy(_write(tmp_path, policy_path, lambda raw: raw.update({"auto_merge": True})))


def test_risk_acceptance_cannot_exceed_a_year(tmp_path, policy_path):
    with pytest.raises(ValidationError):
        load_policy(
            _write(tmp_path, policy_path, lambda raw: raw["risk_acceptance"].update({"max_days": 999}))
        )
