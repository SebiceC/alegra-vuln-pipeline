"""F1/G6: la política se valida, se versiona y no puede ser incoherente."""

import pytest
import yaml
from pydantic import ValidationError

from vulnpipe.models import Automatable, MissionPrevalence, RiskFacts, SsvcDecision, TechnicalImpact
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


def _facts(kev=False, exposed=False, automatable="no", technical_impact="partial"):
    return RiskFacts(
        kev=kev,
        exposed=exposed,
        automatable=Automatable(automatable),
        technical_impact=TechnicalImpact(technical_impact),
    )


class TestCaps:
    """ADR-002: plazo final = plazo SSVC limitado por los topes que apliquen."""

    def test_without_caps_the_ssvc_deadline_applies(self, policy_path):
        policy = load_policy(policy_path).policy
        result = policy.deadline_for(SsvcDecision.TRACK, _facts())
        assert result.fix_hours == 2160
        assert result.basis == ["ssvc:track"]

    def test_kev_caps_track(self, policy_path):
        # Fila 25 de SSVC (active/no/partial/low → Track): sin tope serían 90 días.
        policy = load_policy(policy_path).policy
        result = policy.deadline_for(SsvcDecision.TRACK, _facts(kev=True))
        assert result.fix_hours == 336
        assert result.basis == ["ssvc:track", "cap:kev"]

    def test_exposed_automatable_total_caps_attend_to_three_days(self, policy_path):
        # vuln-001 y vuln-003: Attend (7 días) → 3 días por el tope.
        policy = load_policy(policy_path).policy
        facts = _facts(exposed=True, automatable="yes", technical_impact="total")
        result = policy.deadline_for(SsvcDecision.ATTEND, facts)
        assert result.fix_hours == 72
        assert result.basis == ["ssvc:attend", "cap:expuesto-automatizable-total"]
        assert result.mitigate_hours == 48

    def test_caps_never_extend(self, policy_path):
        # vuln-004/005: expuesto, automatizable, parcial → ningún tope; Attend se mantiene.
        policy = load_policy(policy_path).policy
        facts = _facts(exposed=True, automatable="yes", technical_impact="partial")
        assert policy.deadline_for(SsvcDecision.ATTEND, facts).fix_hours == 168
        # Act (72 h) en KEV: el tope de 14 días no lo alarga.
        assert policy.deadline_for(SsvcDecision.ACT, _facts(kev=True)).fix_hours == 72

    def test_the_smallest_applicable_cap_wins(self, policy_path):
        # vuln-008: KEV + expuesto + automatizable + total → aplican los dos topes; gana 3 días.
        policy = load_policy(policy_path).policy
        facts = _facts(kev=True, exposed=True, automatable="yes", technical_impact="total")
        result = policy.deadline_for(SsvcDecision.TRACK, facts)
        assert result.fix_hours == 72
        assert result.basis[-1] == "cap:expuesto-automatizable-total"

    def test_cap_must_actually_limit_something(self, tmp_path, policy_path):
        with pytest.raises(ValidationError, match="menor que el plazo de Track"):
            load_policy(_write(tmp_path, policy_path, lambda raw: raw["caps"][0].update({"max_hours": 5000})))

    def test_cap_condition_cannot_be_empty(self, tmp_path, policy_path):
        with pytest.raises(ValidationError, match="condición vacía"):
            load_policy(_write(tmp_path, policy_path, lambda raw: raw["caps"][0].update({"when": {}})))

    def test_cap_condition_only_accepts_structured_fields(self, tmp_path, policy_path):
        def mutate(raw):
            raw["caps"][0]["when"] = {"title": "openssl"}

        with pytest.raises(ValidationError):
            load_policy(_write(tmp_path, policy_path, mutate))

    def test_cap_names_are_unique(self, tmp_path, policy_path):
        with pytest.raises(ValidationError, match="únicos"):
            load_policy(_write(tmp_path, policy_path, lambda raw: raw["caps"].append(raw["caps"][0])))


class TestForensicTriage:
    """ADR-003: CVE en KEV con impacto total exige buscar indicios de compromiso."""

    def test_kev_with_total_impact_requires_triage(self, policy_path):
        policy = load_policy(policy_path).policy
        # Filas 1, 3 y 9 de BOD 26-04: no depende de exposición ni de automatización.
        assert policy.requires_forensic_triage(_facts(kev=True, technical_impact="total"))
        assert policy.requires_forensic_triage(
            _facts(kev=True, exposed=True, automatable="yes", technical_impact="total")
        )

    def test_other_combinations_do_not(self, policy_path):
        policy = load_policy(policy_path).policy
        assert not policy.requires_forensic_triage(_facts(kev=True, technical_impact="partial"))
        assert not policy.requires_forensic_triage(
            _facts(exposed=True, automatable="yes", technical_impact="total")
        )

    def test_trigger_is_mandatory(self, tmp_path, policy_path):
        with pytest.raises(ValidationError):
            load_policy(_write(tmp_path, policy_path, lambda raw: raw.update({"forensic_triage_when": []})))


def test_unknown_keys_are_rejected(tmp_path, policy_path):
    with pytest.raises(ValidationError):
        load_policy(_write(tmp_path, policy_path, lambda raw: raw.update({"auto_merge": True})))


def test_risk_acceptance_cannot_exceed_a_year(tmp_path, policy_path):
    with pytest.raises(ValidationError):
        load_policy(
            _write(tmp_path, policy_path, lambda raw: raw["risk_acceptance"].update({"max_days": 999}))
        )
