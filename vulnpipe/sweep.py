"""Barrido programado (G4): lo que pasa con el paso del tiempo, sin esperar un nuevo escaneo.

- Un CVE entra a KEV → se reevalúa SSVC, el plazo se acorta y, si aplica, se pide triage forense.
- Plazos vencidos y aprobaciones sin respuesta → recordatorio y escalamiento (política).
- Aceptaciones de riesgo vencidas → vuelven a exigir una decisión.
- Fuentes que dejan de reportar → alerta (heartbeat, NIST 800-53 RA-5).

En AWS lo dispara EventBridge Scheduler una vez al día; en local, `vulnpipe sweep --now`.
"""

from __future__ import annotations

from datetime import UTC, datetime, time, timedelta

from pydantic import BaseModel

from vulnpipe import inventory as inv
from vulnpipe.enrich import ThreatIntelProvider
from vulnpipe.ledger import Ledger
from vulnpipe.models import (
    AutonomyLevel,
    Exploitation,
    GroupState,
    Inventory,
    PublicWellbeing,
    RiskFacts,
    SsvcDecision,
)
from vulnpipe.policy import Policy
from vulnpipe.standards import ssvc_cisa
from vulnpipe.state import StateStore


class SweepEvent(BaseModel):
    kind: str
    group_id: str | None = None
    detail: str
    escalate_to: str | None = None


def _hours(a: datetime, b: datetime) -> float:
    return (a - b).total_seconds() / 3600


def _reassess_kev(
    state: GroupState, intel_provider: ThreatIntelProvider, policy: Policy
) -> tuple[GroupState, SweepEvent | None]:
    intel = intel_provider.get(state.cve)
    if intel is None or not intel.kev or state.kev or state.ssvc_inputs is None:
        return state, None
    inputs = state.ssvc_inputs.model_copy(update={"exploitation": Exploitation.ACTIVE})
    mw = ssvc_cisa.mission_wellbeing(inputs.mission_prevalence, PublicWellbeing.MINIMAL)
    decision, row = ssvc_cisa.lookup(inputs.exploitation, inputs.automatable, inputs.technical_impact, mw)
    facts = RiskFacts(
        kev=True,
        exposed=state.exposed,
        automatable=inputs.automatable,
        technical_impact=inputs.technical_impact,
    )
    deadline = policy.deadline_for(decision, facts)
    kev_start = (
        datetime.combine(intel.kev_date_added, time(0), tzinfo=UTC) if intel.kev_date_added else state.first_seen
    )
    kev_due = kev_start + timedelta(hours=deadline.fix_hours)
    # El reloj solo se acorta (ADR-002).
    new_due = min(state.due_dates.get("fix", kev_due), kev_due)
    forensic = policy.requires_forensic_triage(facts)
    reasons = list(state.human_required_reasons)
    level = state.autonomy_level
    needs_new_decision = False
    if decision in (SsvcDecision.ATTEND, SsvcDecision.ACT) and level is AutonomyLevel.L1:
        level, needs_new_decision = AutonomyLevel.L2, True
    if forensic:
        level = AutonomyLevel.L3
        if "forensic_triage" not in reasons:
            reasons.append("forensic_triage")
            needs_new_decision = True
    old = state.ssvc_decision.value
    state = state.model_copy(
        update={
            # Una razón humana nueva exige una decisión nueva: la aprobación anterior era para otra cosa.
            "approved_by": None if needs_new_decision else state.approved_by,
            "approved_at": None if needs_new_decision else state.approved_at,
            "kev": True,
            "epss": intel.epss,
            "ssvc_inputs": inputs,
            "ssvc_decision": decision,
            "ssvc_row": row,
            "due_dates": {**state.due_dates, "fix": new_due},
            "forensic_triage_required": state.forensic_triage_required or forensic,
            "human_required_reasons": reasons,
            "autonomy_level": level,
        }
    )
    detail = f"{state.cve} entró a KEV: {old} → {decision.value} (fila {row}), vence {new_due:%Y-%m-%d}"
    if forensic:
        detail += ", requiere triage forense"
    return state, SweepEvent(kind="kev_added", group_id=state.group_id, detail=detail)


def sweep(
    store: StateStore,
    *,
    policy: Policy,
    intel_provider: ThreatIntelProvider,
    inventory: Inventory,
    ledger: Ledger,
    now: datetime,
) -> list[SweepEvent]:
    esc = policy.escalation
    events: list[SweepEvent] = []

    for state in store.all():
        if not state.is_open:
            continue
        group_events: list[SweepEvent] = []

        state, kev_event = _reassess_kev(state, intel_provider, policy)
        if kev_event:
            group_events.append(kev_event)

        due = state.due_dates.get("fix")
        if due and due < now:
            group_events.append(
                SweepEvent(
                    kind="overdue",
                    group_id=state.group_id,
                    detail=f"vencido hace {_hours(now, due):.0f} h ({state.ssvc_decision.value})",
                    escalate_to=esc.escalate_to,
                )
            )
            state = state.model_copy(update={"escalated_to": esc.escalate_to})

        # Aprobar, aceptar el riesgo o pedir el retiro son decisiones humanas válidas.
        decided_by_human = state.approved_by or state.accepted_until or state.retire_requested_by
        if state.needs_human and not decided_by_human and state.decided_at:
            waiting = _hours(now, state.decided_at)
            limit = esc.act_escalate_hours if state.ssvc_decision is SsvcDecision.ACT else esc.attend_escalate_hours
            if waiting >= limit:
                group_events.append(
                    SweepEvent(
                        kind="approval_escalated",
                        group_id=state.group_id,
                        detail=f"sin decisión humana hace {waiting:.0f} h",
                        escalate_to=esc.escalate_to,
                    )
                )
                state = state.model_copy(update={"escalated_to": esc.escalate_to})
            elif waiting >= esc.attend_reminder_hours:
                group_events.append(
                    SweepEvent(
                        kind="approval_reminder",
                        group_id=state.group_id,
                        detail=f"esperando hace {waiting:.0f} h",
                    )
                )

        if state.accepted_until and state.accepted_until < now.date():
            group_events.append(
                SweepEvent(
                    kind="risk_acceptance_expired",
                    group_id=state.group_id,
                    detail=f"la aceptación de {state.accepted_by} venció el {state.accepted_until}",
                )
            )
            state = state.model_copy(update={"accepted_until": None, "accepted_by": None, "acceptance_reason": None})

        if "retire_or_accept_risk" in state.human_required_reasons:
            for asset_id in state.assets_open:
                asset = inv.by_id(inventory, asset_id)
                if asset is not None and ((asset.running_tasks or 0) > 0 or asset.scheduled):
                    group_events.append(
                        SweepEvent(
                            kind="asset_redeployed",
                            group_id=state.group_id,
                            detail=f"{asset_id} volvió a correr",
                        )
                    )

        if group_events:
            store.put(state)
            events += group_events

    for source in policy.sources_allowed:
        last = store.get_meta(f"source:{source}")
        if last is None:
            events.append(SweepEvent(kind="source_never_reported", detail=f"{source} nunca ha reportado"))
        elif _hours(now, datetime.fromisoformat(last)) > policy.heartbeat.max_silence_hours:
            events.append(
                SweepEvent(
                    kind="source_silent",
                    detail=f"{source} sin reportar desde {last}",
                    escalate_to=esc.escalate_to,
                )
            )

    for event in events:
        ledger.append("sweep_event", ts=now, group_id=event.group_id, payload=event.model_dump(exclude={"group_id"}))
    return events
