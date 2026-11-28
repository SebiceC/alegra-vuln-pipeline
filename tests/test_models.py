"""F1: las reglas de seguridad viven en los modelos y no se pueden saltar."""

from datetime import UTC, date, datetime

import pytest
from pydantic import ValidationError

from vulnpipe.models import (
    HumanAction,
    HumanDecision,
    Rule,
    RuleEffect,
    RuleStatus,
    SsvcDecision,
    VexJustification,
    VexStatement,
    VexStatus,
)

NOW = datetime(2026, 11, 28, tzinfo=UTC)


class TestVex:
    def test_not_affected_requires_justification_and_verification(self):
        with pytest.raises(ValidationError, match="justificación"):
            VexStatement(status=VexStatus.NOT_AFFECTED, verified_by="sbom:x")
        with pytest.raises(ValidationError, match="verificación"):
            VexStatement(status=VexStatus.NOT_AFFECTED, justification=VexJustification.COMPONENT_NOT_PRESENT)
        ok = VexStatement(
            status=VexStatus.NOT_AFFECTED,
            justification=VexJustification.COMPONENT_NOT_PRESENT,
            verified_by="sbom:reports-service",
        )
        assert ok.status is VexStatus.NOT_AFFECTED

    def test_affected_requires_action_statement(self):
        with pytest.raises(ValidationError, match="action_statement"):
            VexStatement(status=VexStatus.AFFECTED)

    def test_fixed_requires_rescan_evidence(self):
        with pytest.raises(ValidationError, match="re-escaneo"):
            VexStatement(status=VexStatus.FIXED)

    def test_justification_only_for_not_affected(self):
        with pytest.raises(ValidationError):
            VexStatement(
                status=VexStatus.AFFECTED,
                action_statement="aceptar riesgo",
                justification=VexJustification.COMPONENT_NOT_PRESENT,
            )


class TestHumanDecision:
    def test_accept_risk_needs_until_and_reason(self):
        with pytest.raises(ValidationError, match="until"):
            HumanDecision(group_id="G-1", action=HumanAction.ACCEPT_RISK, by="seb", reason="x", ts=NOW)
        with pytest.raises(ValidationError, match="motivo"):
            HumanDecision(
                group_id="G-1", action=HumanAction.ACCEPT_RISK, by="seb", until=date(2027, 1, 1), ts=NOW
            )

    def test_confirm_not_affected_needs_evidence(self):
        with pytest.raises(ValidationError, match="evidencia"):
            HumanDecision(group_id="G-1", action=HumanAction.CONFIRM_NOT_AFFECTED, by="seb", ts=NOW)

    def test_actor_is_mandatory(self):
        with pytest.raises(ValidationError):
            HumanDecision(group_id="G-1", action=HumanAction.APPROVE, by="", ts=NOW)


def _rule(**overrides):
    base = dict(
        id="R-001",
        description="devDependency ausente del SBOM de producción",
        match={"package.scope": "devDependency"},
        effect=RuleEffect.SUGGEST_VEX_WITH_EVIDENCE_CHECK,
        params={
            "status": "not_affected",
            "justification": "component_not_present",
            "evidence_check": "sbom",
        },
        expires=date(2027, 3, 1),
    )
    base.update(overrides)
    return Rule(**base)


class TestRules:
    def test_valid_rule_is_proposed_by_default(self):
        assert _rule().status is RuleStatus.PROPOSED

    def test_rule_cannot_match_untrusted_free_text(self):
        with pytest.raises(ValidationError, match="no permitidos"):
            _rule(match={"advisoryDescription": "not applicable"})

    def test_rule_suggesting_not_affected_must_run_a_check(self):
        with pytest.raises(ValidationError, match="verificación"):
            _rule(params={"status": "not_affected", "justification": "component_not_present"})

    def test_rule_cannot_lower_or_close(self):
        with pytest.raises(ValidationError, match="prohibidos"):
            _rule(effect=RuleEffect.AUTO_ROUTE, params={"route_to": "platform", "lower_to": "track"})

    def test_raise_priority_needs_valid_decision(self):
        assert _rule(effect=RuleEffect.RAISE_PRIORITY, params={"min_decision": "attend"})
        with pytest.raises(ValueError):
            _rule(effect=RuleEffect.RAISE_PRIORITY, params={"min_decision": "urgentisimo"})

    def test_active_rule_requires_human_approval(self):
        with pytest.raises(ValidationError, match="aprobación humana"):
            _rule(status=RuleStatus.ACTIVE)
        assert _rule(status=RuleStatus.ACTIVE, approved_by="sebastian").approved_by == "sebastian"


def test_ssvc_rank_orders_urgency():
    ordered = sorted(SsvcDecision, key=lambda d: d.rank)
    assert ordered == [SsvcDecision.TRACK, SsvcDecision.TRACK_STAR, SsvcDecision.ATTEND, SsvcDecision.ACT]
