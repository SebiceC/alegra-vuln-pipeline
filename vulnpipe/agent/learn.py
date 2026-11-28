"""Aprendizaje (G5b): de los casos que una persona resolvió, la IA propone reglas.

"Cada alerta investigada se convierte en un runbook o flujo automatizado" (misión del cargo).
La regla propuesta se valida por código antes de guardarse:
- cumple el modelo `Rule` (solo campos estructurados, efectos permitidos, nada que baje el riesgo);
- reproduce su caso de origen (si no coincide con el caso que la originó, está mal planteada);
- nace como `proposed`: solo se aplica cuando una persona la aprueba.
"""

from __future__ import annotations

import json
from datetime import datetime

from pydantic import ValidationError

from vulnpipe.agent.prompts import Prompts, untrusted
from vulnpipe.agent.providers import LLMProvider, ProviderError, RoutedProvider
from vulnpipe.agent.tasks import _forbidden
from vulnpipe.ledger import Ledger
from vulnpipe.models import Decision, Rule
from vulnpipe.policy import AiPolicy, ModelChoice
from vulnpipe.rules import RuleBook, make_rule, matches
from vulnpipe.state import StateStore


def _case(state) -> dict:
    d = state.last_decision
    return {
        "case": state.group_id,
        "lane": d.get("lane"),
        "root_cause": d.get("root_cause"),
        "package_scope": d.get("package_scope"),
        "ssvc": state.ssvc_decision.value,
        "manipulation_suspected": state.manipulation_suspected,
        "human_decisions": [
            {"action": h.action.value, "reason": h.reason, "owner": h.owner, "evidence": h.evidence}
            for h in state.human_decisions
        ],
    }


def propose_rules(
    store: StateStore,
    provider: LLMProvider,
    rulebook: RuleBook,
    ledger: Ledger,
    *,
    now: datetime,
    ai_policy: AiPolicy | None = None,
    override: ModelChoice | None = None,
) -> tuple[list[Rule], list[str]]:
    prompts = Prompts()
    ai_policy = ai_policy or AiPolicy(max_calls_per_run=1, max_tokens=2000, only_for=[])
    routed = RoutedProvider(provider, ai_policy, override)
    cases = [s for s in store.all() if s.human_decisions]
    if not cases:
        return [], ["no hay casos resueltos por personas de los que aprender"]
    payload = untrusted(json.dumps([_case(s) for s in cases], ensure_ascii=False, indent=1))
    user = f"Tarea: learn\n{prompts.tasks['learn']}\n\n{payload}"
    try:
        raw = routed.complete(task="learn", key="cases", system=prompts.system, user=user, max_tokens=2000)
    except ProviderError as exc:
        ledger.append("ai_error", ts=now, actor="ai", payload={"task": "learn", "error": str(exc),
                      "usage": routed.last_call}, model_id=routed.label)  # fmt: skip
        return [], [f"sin respuesta del modelo: {exc}"]

    by_id = {s.group_id: s for s in cases}
    proposed: list[Rule] = []
    log: list[str] = []
    for item in raw.get("rules", []):
        source = item.get("source_case")
        reason = None
        # Fuera de `params` no puede haber campos de decisión; `params` lo valida el modelo Rule.
        if bad := _forbidden({k: v for k, v in item.items() if k != "params"}):
            reason = f"campos prohibidos {sorted(bad)}"
        elif source not in by_id:
            reason = f"caso de origen inexistente: {source}"
        else:
            try:
                rule = make_rule(
                    rulebook.next_id(),
                    {k: item.get(k) for k in ("description", "match", "effect", "params")},
                    today=now,
                    source_cases=[source],
                )
            except ValidationError as exc:
                reason = f"regla inválida: {exc.errors()[0]['msg']}"
            except ValueError as exc:
                reason = f"regla inválida: {exc}"
            else:
                if not matches(rule, Decision.model_validate(by_id[source].last_decision)):
                    reason = "no reproduce su caso de origen"
        ledger.append(
            "ai_rule_rejected" if reason else "ai_rule_proposed",
            ts=now,
            actor="ai",
            payload={"proposal": item, "reason": reason, "usage": routed.last_call},
            prompt_version=prompts.version,
            model_id=routed.label,
        )
        if reason:
            log.append(f"DESCARTADA: {item.get('description')} ({reason})")
            continue
        if not rulebook.add(rule):
            log.append(f"YA EXISTE: {rule.description}")
            continue
        proposed.append(rule)
        log.append(f"PROPUESTA {rule.id}: {rule.description}")
    rulebook.save()
    return proposed, log
