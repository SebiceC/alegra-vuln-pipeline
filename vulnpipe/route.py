"""Ruteo: plazo (ADR-002), autonomía y razones humanas (ADR-001), mitigación y reevaluación.

La autonomía parte de SSVC y solo puede SUBIR por condiciones que exigen a una persona.
Nada en este módulo la baja.
"""

from __future__ import annotations

from datetime import UTC, datetime, time, timedelta

from vulnpipe.models import (
    AssetContext,
    AutonomyLevel,
    FindingGroup,
    Lane,
    RiskFacts,
    SsvcDecision,
    SsvcResult,
    ThreatIntel,
)
from vulnpipe.policy import DeadlineResult, Policy

_LEVELS = [AutonomyLevel.L0, AutonomyLevel.L1, AutonomyLevel.L2, AutonomyLevel.L3]
_DEFAULT_LEVEL = {
    SsvcDecision.TRACK: AutonomyLevel.L1,
    SsvcDecision.TRACK_STAR: AutonomyLevel.L1,
    SsvcDecision.ATTEND: AutonomyLevel.L2,
    SsvcDecision.ACT: AutonomyLevel.L2,
}

# Razones que fuerzan L3 (ADR-001) y razones informativas.
L3_REASONS = ("manipulation_suspected", "forensic_triage", "retire_or_accept_risk", "fleet_reboot")


def clock_start(batch_clock: datetime, intel: ThreatIntel | None) -> datetime:
    """Lo primero entre el reloj del lote y la entrada a KEV (criterio de CISA BOD 26-04)."""
    if intel is not None and intel.kev and intel.kev_date_added:
        kev_start = datetime.combine(intel.kev_date_added, time(0), tzinfo=UTC)
        return min(batch_clock, kev_start)
    return batch_clock


def mitigation_for(group: FindingGroup, ctx: AssetContext) -> str | None:
    """Ruta sin parche (ISO/IEC 27002 8.8): mitigar mientras no exista corrección."""
    if group.fixed_version is not None:
        return None
    if ctx.exposed:
        return "Regla WAF o feature flag sobre el componente afectado (supuesto S15)"
    return "Restringir el acceso de red al componente afectado"


def human_reasons(group: FindingGroup, ctx: AssetContext, forensic: bool) -> list[str]:
    reasons = []
    if group.manipulation_suspected:
        reasons.append("manipulation_suspected")
    if forensic:
        reasons.append("forensic_triage")
    if ctx.running is False:
        reasons.append("retire_or_accept_risk")
    if group.lane is Lane.OS_HOST:
        reasons.append("fleet_reboot")
    if ctx.owner_source == "default":
        reasons.append("no_owner_in_inventory")
    if group.fixed_version is None:
        reasons.append("no_fix_available")
    return reasons


def autonomy(decision: SsvcDecision, reasons: list[str]) -> AutonomyLevel:
    level = _DEFAULT_LEVEL[decision]
    if any(r in L3_REASONS for r in reasons):
        level = max(level, AutonomyLevel.L3, key=_LEVELS.index)
    return level


def due_dates(start: datetime, deadline: DeadlineResult, exposed: bool) -> dict[str, datetime]:
    dates = {"fix": start + timedelta(hours=deadline.fix_hours)}
    if deadline.mitigate_hours is not None and exposed:
        dates["mitigate"] = start + timedelta(hours=deadline.mitigate_hours)
    return dates


def reassessment_triggers(ctx: AssetContext) -> list[str]:
    triggers = ["kev_added", "epss_threshold", "exposure_changed", "risk_acceptance_expired"]
    if ctx.running is False:
        triggers.append("asset_redeployed")
    return triggers


def risk_facts(ssvc: SsvcResult, ctx: AssetContext, intel: ThreatIntel | None) -> RiskFacts:
    return RiskFacts(
        kev=bool(intel and intel.kev),
        exposed=ctx.exposed,
        automatable=ssvc.inputs.automatable,
        technical_impact=ssvc.inputs.technical_impact,
    )


def deadline_and_flags(
    ssvc: SsvcResult, ctx: AssetContext, intel: ThreatIntel | None, policy: Policy
) -> tuple[DeadlineResult, bool]:
    facts = risk_facts(ssvc, ctx, intel)
    return policy.deadline_for(ssvc.decision, facts), policy.requires_forensic_triage(facts)
