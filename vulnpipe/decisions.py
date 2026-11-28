"""Decisiones humanas (G3): aprobar, rechazar, aceptar riesgo, retirar y confirmar no afectado.

Aquí se cierra la cadena de evidencia que pide ISO/IEC 27002 8.8: cada decisión humana queda
con quién, cuándo, por qué y con qué evidencia, en el estado y en el ledger. Las decisiones
que el pipeline no pidió, o que no tienen respaldo, se rechazan (y el rechazo también queda).
"""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path

from vulnpipe import inventory as inv
from vulnpipe.ledger import Ledger
from vulnpipe.models import (
    GroupState,
    HumanAction,
    HumanDecision,
    Inventory,
    VexJustification,
    VexStatus,
)
from vulnpipe.policy import Policy
from vulnpipe.state import StateStore, transition


class HumanDecisionError(ValueError):
    pass


def _check_evidence(evidence: str, state: GroupState, inventory: Inventory, repos_dir: Path) -> VexJustification:
    """La evidencia se verifica, no se cree: debe existir y probar lo que dice."""
    kind, _, ref = evidence.partition(":")
    if kind == "sbom":
        asset = inv.by_id(inventory, ref)
        if asset is None or asset.sbom is None:
            raise HumanDecisionError(f"evidencia inválida: {ref} no tiene SBOM en el inventario")
        names = {entry.rsplit("@", 1)[0] for entry in asset.sbom}
        if state.package_name and state.package_name in names:
            raise HumanDecisionError(f"evidencia inválida: el SBOM de {ref} SÍ contiene {state.package_name}")
        return VexJustification.COMPONENT_NOT_PRESENT
    if kind == "code":
        path = (repos_dir / ref).resolve()
        if repos_dir.resolve() not in path.parents or not path.is_file():
            raise HumanDecisionError(f"evidencia inválida: no existe {ref} en los repos")
        return VexJustification.VULNERABLE_CODE_NOT_IN_EXECUTE_PATH
    raise HumanDecisionError("evidencia inválida: use sbom:<activo> o code:<repo>/<archivo>")


def apply_human_decision(
    decision: HumanDecision,
    store: StateStore,
    *,
    policy: Policy,
    inventory: Inventory,
    ledger: Ledger,
    repos_dir: Path,
) -> GroupState:
    actor = f"human:{decision.by}"
    try:
        state = _apply(decision, store, policy=policy, inventory=inventory, repos_dir=repos_dir, actor=actor)
    except HumanDecisionError as exc:
        ledger.append(
            "human_decision_rejected",
            ts=decision.ts,
            actor=actor,
            group_id=decision.group_id,
            payload={**decision.model_dump(mode="json"), "error": str(exc)},
        )
        raise
    state = state.model_copy(update={"human_decisions": [*state.human_decisions, decision]})
    store.put(state)
    ledger.append(
        "human_decision",
        ts=decision.ts,
        actor=actor,
        group_id=decision.group_id,
        payload={**decision.model_dump(mode="json"), "result_status": state.vex_status.value},
    )
    return state


def _apply(
    d: HumanDecision, store: StateStore, *, policy: Policy, inventory: Inventory, repos_dir: Path, actor: str
) -> GroupState:
    state = store.get(d.group_id)
    if state is None:
        raise HumanDecisionError(f"no existe el grupo {d.group_id}")
    if state.manipulation_suspected and d.by not in policy.security_approvers:
        raise HumanDecisionError("caso con sospecha de manipulación: solo lo resuelve el equipo de seguridad")
    if not state.is_open and d.action is not HumanAction.REJECT:
        raise HumanDecisionError(f"el grupo está {state.vex_status.value}: no hay nada que decidir")

    if d.action is HumanAction.APPROVE:
        if not state.needs_human:
            raise HumanDecisionError("este grupo es L1: el pipeline no pidió aprobación")
        update = {"approved_by": d.by, "approved_at": d.ts, "escalated_to": None}
        if state.vex_status is VexStatus.UNDER_INVESTIGATION and state.manipulation_suspected:
            # Seguridad revisó: el hallazgo es real; la instrucción maliciosa queda en el ledger.
            state = transition(state, VexStatus.AFFECTED, actor=actor, reason="revisión de seguridad: aplica", at=d.ts)
            update["manipulation_suspected"] = False
        return state.model_copy(update=update)

    if d.action is HumanAction.REJECT:
        return state.model_copy(update={"rejected_reason": d.reason})

    if d.action is HumanAction.ASSIGN_OWNER:
        # Resuelve "sin dueño en el inventario"; la IA puede convertirlo en regla (F6).
        reasons = [r for r in state.human_required_reasons if r != "no_owner_in_inventory"]
        return state.model_copy(update={"owner": d.owner, "human_required_reasons": reasons})

    if d.action is HumanAction.ACCEPT_RISK:
        if state.vex_status is not VexStatus.AFFECTED:
            raise HumanDecisionError("solo se acepta el riesgo de algo confirmado como affected")
        limit = d.ts.date() + timedelta(days=policy.risk_acceptance.max_days)
        if d.until is None or d.until > limit:
            raise HumanDecisionError(f"la aceptación no puede superar {policy.risk_acceptance.max_days} días ({limit})")
        return state.model_copy(update={"accepted_until": d.until, "accepted_by": d.by, "acceptance_reason": d.reason})

    if d.action is HumanAction.RETIRE:
        if state.vex_status is not VexStatus.AFFECTED:
            raise HumanDecisionError("solo se retira un activo affected")
        return state.model_copy(update={"retire_requested_by": d.by})

    if d.action is HumanAction.CONFIRM_NOT_AFFECTED:
        justification = _check_evidence(d.evidence or "", state, inventory, repos_dir)
        state = transition(state, VexStatus.NOT_AFFECTED, actor=actor, reason=f"evidencia {d.evidence}", at=d.ts)
        return state.model_copy(update={"vex_justification": justification, "verified_by": d.evidence})

    # MARK_FALSE_POSITIVE: decisión humana de riesgo (L3), con su motivo como evidencia.
    state = transition(state, VexStatus.NOT_AFFECTED, actor=actor, reason=f"falso positivo: {d.reason}", at=d.ts)
    return state.model_copy(
        update={"vex_justification": VexJustification.VULNERABLE_CODE_NOT_PRESENT, "verified_by": actor}
    )
