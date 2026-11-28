"""Orquestación del agente sobre los grupos de una ejecución, y aplicación de efectos (solo suben).

Solo trabaja en los grupos que la política indica (`ai.only_for`: Attend, Act o manipulación):
en Track no se gasta. Cada sugerencia, aceptada o rechazada, queda en el ledger con la versión
del prompt y el modelo (AU-12). Si se agota el presupuesto, el resto sigue sin IA.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta

from vulnpipe.agent.prompts import Prompts
from vulnpipe.agent.providers import (
    DATA_DIR,
    BudgetedProvider,
    BudgetExceeded,
    LLMProvider,
    ProviderError,
    RoutedProvider,
)
from vulnpipe.agent.tasks import AgentInputs, run_task
from vulnpipe.dedupe import group_findings
from vulnpipe.ledger import Ledger
from vulnpipe.models import Automatable, AutonomyLevel, FindingGroup, GroupState, PublicWellbeing, RiskFacts
from vulnpipe.pipeline import Env, RunResult
from vulnpipe.policy import ModelChoice, Policy
from vulnpipe.standards import ssvc_cisa
from vulnpipe.state import StateStore

_LEVELS = [AutonomyLevel.L0, AutonomyLevel.L1, AutonomyLevel.L2, AutonomyLevel.L3]


def task_plan(group: FindingGroup, state: GroupState, env: Env) -> list[str]:
    plan = []
    if any(u.field in ("advisoryDescription", "notes") for f in group.findings for u in f.untrusted):
        plan.append("injection")
    if group.lane.value == "code" and group.package is not None and state.last_decision.get("repo"):
        plan.append("reachability")
    if group.cve and (DATA_DIR / "advisories" / f"{group.cve}.osv.json").exists():
        plan.append("contrast")
    if group.fixed_version and group.package is not None:
        plan.append("remediation")
    plan.append("summary")
    return plan


def _raise_level(state: GroupState, level: AutonomyLevel, reason: str) -> GroupState:
    reasons = (
        state.human_required_reasons
        if reason in state.human_required_reasons
        else [*state.human_required_reasons, reason]
    )
    return state.model_copy(
        update={
            "autonomy_level": max(state.autonomy_level, level, key=_LEVELS.index),
            "human_required_reasons": reasons,
        }
    )


def apply_effects(state: GroupState, effects: list[str], policy: Policy) -> tuple[GroupState, list[str]]:
    """Traduce efectos VERIFICADOS en cambios de estado. Todos suben el riesgo o piden a una persona."""
    notes: list[str] = []
    if "manipulation_suspected" in effects and not state.manipulation_suspected:
        state = _raise_level(
            state.model_copy(update={"manipulation_suspected": True}), AutonomyLevel.L3, "manipulation_suspected"
        )
        notes.append("la IA detectó instrucciones dirigidas a la IA que el guard no marcó")
    if "source_contradiction" in effects:
        state = _raise_level(state, AutonomyLevel.L2, "source_contradiction")
        notes.append("las fuentes se contradicen: revisión humana")
    inputs = state.ssvc_inputs
    if "unauthenticated_entrypoint" in effects and inputs and inputs.automatable is Automatable.NO and state.exposed:
        inputs = inputs.model_copy(update={"automatable": Automatable.YES})
        mw = ssvc_cisa.mission_wellbeing(inputs.mission_prevalence, PublicWellbeing.MINIMAL)
        decision, row = ssvc_cisa.lookup(inputs.exploitation, inputs.automatable, inputs.technical_impact, mw)
        facts = RiskFacts(
            kev=state.kev,
            exposed=state.exposed,
            automatable=inputs.automatable,
            technical_impact=inputs.technical_impact,
        )
        deadline = policy.deadline_for(decision, facts)
        start = datetime.fromisoformat(state.last_decision.get("clock_start") or state.first_seen.isoformat())
        due = min(
            state.due_dates.get("fix", start + timedelta(hours=deadline.fix_hours)),
            start + timedelta(hours=deadline.fix_hours),
        )
        old = f"{state.ssvc_decision.value} (fila {state.ssvc_row})"
        state = state.model_copy(
            update={
                "ssvc_inputs": inputs,
                "ssvc_decision": decision,
                "ssvc_row": row,
                "due_dates": {**state.due_dates, "fix": due},
            }
        )
        if decision.rank >= 2:
            state = _raise_level(state, AutonomyLevel.L2, "ai_reachability")
        notes.append(
            "punto de entrada sin autenticación verificado: Automatable no → yes, "
            f"{old} → {decision.value} (fila {row})"
        )
    return state, notes


def run_agent(
    result: RunResult,
    env: Env,
    store: StateStore,
    ledger: Ledger,
    provider: LLMProvider,
    *,
    at: datetime,
    override: ModelChoice | None = None,
) -> list[str]:
    policy = env.policy.policy
    prompts = Prompts()
    routed = RoutedProvider(BudgetedProvider(provider, policy.ai.max_calls_per_run), policy.ai, override)
    registry = json.loads((DATA_DIR / "registry" / "versions.json").read_text(encoding="utf-8"))
    groups = {g.group_id: g for g in group_findings(result.ingest.findings, env.inventory)}
    log: list[str] = []

    for decision in result.decisions:
        state = store.get(decision.group_id)
        if state is None or not state.is_open:
            continue
        tags = {state.ssvc_decision.value} | ({"manipulation"} if state.manipulation_suspected else set())
        if not tags & set(policy.ai.only_for):
            continue
        group = groups[decision.group_id]
        inputs = AgentInputs(group, state, env.repos_dir, DATA_DIR / "advisories", registry, env.patterns)
        analysis = dict(state.ai_analysis)
        for name in task_plan(group, state, env):
            if analysis.get(name, {}).get("prompt_version") == prompts.version:
                continue  # ya analizado con este prompt: no se vuelve a gastar
            try:
                tr = run_task(name, inputs, routed, prompts, decision.finding_ids[0], policy.ai.max_tokens)
            except BudgetExceeded as exc:
                ledger.append("ai_budget_exceeded", ts=at, actor="ai", payload={"detail": str(exc)})
                store.put(state.model_copy(update={"ai_analysis": analysis}))
                return [*log, f"presupuesto agotado ({exc}); el resto sigue sin IA"]
            except ProviderError as exc:
                ledger.append(
                    "ai_error",
                    ts=at,
                    actor="ai",
                    group_id=state.group_id,
                    payload={"task": name, "error": str(exc), "usage": routed.last_call},
                    model_id=routed.label,
                )
                # Visible en consola y en la salida de Step Functions, no solo en el ledger.
                log.append(f"{state.group_id} {name}: ERROR ({str(exc)[:300]})")
                continue
            ledger.append(
                "ai_suggestion" if tr.accepted else "ai_suggestion_rejected",
                ts=at,
                actor="ai",
                group_id=state.group_id,
                payload={
                    "task": name,
                    "output": tr.output,
                    "effects": tr.effects,
                    "reason": tr.reason,
                    "usage": routed.last_call,  # tokens, latencia, modelo y esfuerzo (ADR-004)
                },
                prompt_version=prompts.version,
                model_id=routed.label,
            )
            if not tr.accepted:
                log.append(f"{state.group_id} {name}: DESCARTADA ({tr.reason})")
                continue
            analysis[name] = {
                "output": tr.output,
                "effects": tr.effects,
                "provider": provider.name,
                "model_id": routed.last_call.get("model") or provider.model_id,
                "effort": routed.last_call.get("effort"),
                "prompt_version": prompts.version,
            }
            state, notes = apply_effects(state, tr.effects, policy)
            log.append(f"{state.group_id} {name}: aceptada{' · ' + '; '.join(notes) if notes else ''}")
        store.put(state.model_copy(update={"ai_analysis": analysis}))
    return log
