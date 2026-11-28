"""Motor de reglas aprendidas (G5b): cada caso resuelto por una persona puede volverse automático.

La IA PROPONE reglas (agent/learn.py); una persona las ACTIVA (`vulnpipe rules approve`);
este módulo, determinista, las APLICA. Los límites viven en el modelo `Rule`: solo campos
estructurados, nunca texto libre, nunca bajar el riesgo ni cerrar. Cada aplicación queda en
el ledger y en el grupo ("resuelto por la regla R-001, aprobada por X").
"""

from __future__ import annotations

import json
from datetime import date, datetime
from pathlib import Path

from vulnpipe.models import AutonomyLevel, Decision, Rule, RuleEffect, RuleStatus

_LEVELS = [AutonomyLevel.L0, AutonomyLevel.L1, AutonomyLevel.L2, AutonomyLevel.L3]


class RuleBook:
    """Reglas guardadas en <out>/rules.json (versionables y revisables como cualquier política)."""

    def __init__(self, path: Path) -> None:
        self.path = path
        raw = json.loads(path.read_text(encoding="utf-8")) if path.exists() else []
        self.rules: list[Rule] = [Rule.model_validate(r) for r in raw]

    def save(self) -> None:
        data = [r.model_dump(mode="json") for r in self.rules]
        self.path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")

    def get(self, rule_id: str) -> Rule:
        for rule in self.rules:
            if rule.id == rule_id:
                return rule
        raise KeyError(rule_id)

    def next_id(self) -> str:
        return f"R-{len(self.rules) + 1:03d}"

    def add(self, rule: Rule) -> bool:
        """Agrega la regla salvo que ya exista una equivalente vigente. Devuelve si la agregó."""
        if any(
            r.match == rule.match and r.effect is rule.effect and r.status is not RuleStatus.RETIRED for r in self.rules
        ):
            return False
        self.rules.append(rule)
        return True

    def set_status(self, rule_id: str, status: RuleStatus, *, by: str) -> Rule:
        rule = self.get(rule_id)
        updated = Rule.model_validate(
            {
                **rule.model_dump(),
                "status": status,
                "approved_by": by if status is RuleStatus.ACTIVE else rule.approved_by,
            }
        )
        self.rules = [updated if r.id == rule_id else r for r in self.rules]
        return updated

    def active(self, today: date) -> list[Rule]:
        return [r for r in self.rules if r.status is RuleStatus.ACTIVE and r.expires >= today]


def field_value(decision: Decision, field: str):
    """Valor estructurado de la decisión para un campo de RULE_MATCH_FIELDS (None si no aplica)."""
    values = {
        "category": "code" if decision.lane.value == "code" else "os",
        "lane": decision.lane.value,
        "package.scope": decision.package_scope,
        "root_cause": decision.root_cause,
        "base_image": decision.root_cause if decision.lane.value == "os-container" else None,
        "manipulation_suspected": decision.manipulation_suspected,
        "ssvc.decision": decision.ssvc.decision.value,
    }
    return values.get(field)


def matches(rule: Rule, decision: Decision) -> bool:
    return all(field_value(decision, k) == v for k, v in rule.match.items())


def apply_rules(decisions: list[Decision], rules: list[Rule]) -> tuple[list[Decision], list[tuple[str, str]]]:
    """Aplica las reglas activas. Devuelve las decisiones y los pares (group_id, rule_id) aplicados."""
    applied: list[tuple[str, str]] = []
    out: list[Decision] = []
    for decision in decisions:
        for rule in rules:
            if not matches(rule, decision):
                continue
            if rule.effect is RuleEffect.AUTO_ROUTE and rule.params.get("owner"):
                reasons = [r for r in decision.human_required_reasons if r != "no_owner_in_inventory"]
                decision = decision.model_copy(
                    update={"owner": rule.params["owner"], "human_required_reasons": reasons}
                )
            elif rule.effect is RuleEffect.RAISE_PRIORITY:
                # Solo sube: pide atención humana; nunca cambia la tabla de CISA ni baja nada.
                level = max(decision.autonomy_level, AutonomyLevel.L2, key=_LEVELS.index)
                reasons = [*decision.human_required_reasons, f"rule:{rule.id}"]
                decision = decision.model_copy(update={"autonomy_level": level, "human_required_reasons": reasons})
            elif rule.effect is RuleEffect.SUGGEST_VEX_WITH_EVIDENCE_CHECK:
                # La regla no confía: el estado VEX solo cambia si el SBOM ya lo verificó (vex.py).
                pass
            decision = decision.model_copy(update={"rules_applied": [*decision.rules_applied, rule.id]})
            applied.append((decision.group_id, rule.id))
        out.append(decision)
    return out, applied


def make_rule(rule_id: str, data: dict, *, today: datetime, source_cases: list[str]) -> Rule:
    """Construye y VALIDA una regla propuesta (por la IA). Siempre nace como 'proposed'."""
    return Rule.model_validate(
        {
            **data,
            "id": rule_id,
            "status": RuleStatus.PROPOSED,
            "proposed_by": "ai",
            "approved_by": None,
            "source_cases": source_cases,
            "expires": data.get("expires") or date(today.year + 1, today.month, min(today.day, 28)).isoformat(),
        }
    )
