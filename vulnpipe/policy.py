"""Política de seguridad fuera del código (config/policy.yaml).

Los plazos, umbrales y límites son decisiones internas de Alegra: el equipo de
seguridad los ajusta sin tocar el código. Cada ejecución registra `policy_version`
(hash del contenido) en el ledger, para saber con qué reglas se tomó cada decisión.
La tabla SSVC de CISA NO está aquí: es un estándar, no se configura.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from vulnpipe.models import Automatable, MissionPrevalence, RiskFacts, SsvcDecision, TechnicalImpact

DEFAULT_POLICY_PATH = Path(__file__).resolve().parent.parent / "config" / "policy.yaml"


class Condition(BaseModel):
    """Condición sobre hechos de riesgo. Se cumple si TODOS los campos indicados coinciden.

    Solo admite estos cuatro campos estructurados (los mismos de CISA BOD 26-04);
    nunca texto libre del escáner.
    """

    model_config = ConfigDict(extra="forbid")

    kev: bool | None = None
    exposed: bool | None = None
    automatable: Automatable | None = None
    technical_impact: TechnicalImpact | None = None

    @model_validator(mode="after")
    def _not_empty(self) -> Condition:
        if not self.model_dump(exclude_none=True):
            raise ValueError("una condición vacía aplicaría a todo; indica al menos un campo")
        return self

    def matches(self, facts: RiskFacts) -> bool:
        return all(getattr(facts, name) == value for name, value in self.model_dump(exclude_none=True).items())


class Cap(BaseModel):
    """Tope de plazo: si la condición se cumple, el plazo no puede superar max_hours."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1)
    when: Condition
    max_hours: int = Field(gt=0)
    reference: str = Field(min_length=1)  # de dónde sale el valor (ADR-002)


class DeadlineResult(BaseModel):
    fix_hours: int
    mitigate_hours: int | None
    basis: list[str]  # qué fijó el plazo, p. ej. ["ssvc:attend", "cap:expuesto-automatizable-total"]


class Deadline(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mitigate_hours: int | None = Field(default=None, gt=0)
    fix_hours: int = Field(gt=0)


class Escalation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    attend_reminder_hours: int = Field(gt=0)
    attend_escalate_hours: int = Field(gt=0)
    act_escalate_hours: int = Field(gt=0)
    escalate_to: str


class RiskAcceptance(BaseModel):
    model_config = ConfigDict(extra="forbid")

    max_days: int = Field(gt=0, le=365)


AI_TASKS = ("injection", "reachability", "contrast", "remediation", "summary", "learn")
Effort = Literal["low", "medium", "high", "xhigh", "max"]


class ModelChoice(BaseModel):
    """Modelo y esfuerzo para una tarea (ADR-004). None = hereda el valor por defecto."""

    model_config = ConfigDict(extra="forbid")

    model: str | None = None
    effort: Effort | None = None


class AiPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    provider: str = "offline"
    # Nombre canónico (claude-sonnet-5-5); cada proveedor lo traduce a su ID (Bedrock: anthropic.…).
    model: str | None = None
    effort: Effort | None = None
    per_task: dict[str, ModelChoice] = Field(default_factory=dict)
    max_calls_per_run: int = Field(ge=0)
    max_tokens: int = Field(gt=0)
    only_for: list[str]

    @model_validator(mode="after")
    def _known_tasks(self) -> AiPolicy:
        if unknown := set(self.per_task) - set(AI_TASKS):
            raise ValueError(f"tareas desconocidas en ai.per_task: {sorted(unknown)}")
        return self

    def choice_for(self, task: str, override: ModelChoice | None = None) -> ModelChoice:
        """Resuelve modelo y esfuerzo de una tarea: override (CLI) > per_task > valor por defecto."""
        chosen = ModelChoice(model=self.model, effort=self.effort)
        for layer in (self.per_task.get(task), override):
            if layer is not None:
                chosen = ModelChoice(model=layer.model or chosen.model, effort=layer.effort or chosen.effort)
        return chosen


class Heartbeat(BaseModel):
    model_config = ConfigDict(extra="forbid")

    max_silence_hours: int = Field(gt=0)


class Policy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: int
    sources_allowed: list[str] = Field(min_length=1)
    deadlines: dict[SsvcDecision, Deadline]
    # Topes sobre el plazo SSVC: el plazo final es el menor que aplique (ADR-002).
    caps: list[Cap] = Field(default_factory=list)
    # Cuándo se exige triage forense además de la corrección (ADR-001, ADR-003).
    forensic_triage_when: list[Condition] = Field(min_length=1)
    escalation: Escalation
    risk_acceptance: RiskAcceptance
    epss_reassess_threshold: float = Field(ge=0, le=1)
    mission_by_function: dict[str, MissionPrevalence]
    lane_owner: dict[str, str]
    default_owner: str
    heartbeat: Heartbeat
    ai: AiPolicy
    # Quiénes pueden resolver casos con sospecha de manipulación (ADR-001, L3).
    security_approvers: list[str] = Field(min_length=1)
    # Línea base manual para medir el ahorro (supuesto S23); no afecta decisiones.
    manual_triage_minutes_per_finding: int = Field(default=30, gt=0)

    @model_validator(mode="after")
    def _all_decisions_have_deadlines(self) -> Policy:
        missing = set(SsvcDecision) - set(self.deadlines)
        if missing:
            raise ValueError(f"faltan plazos para: {sorted(d.value for d in missing)}")
        # Plazos coherentes: una decisión más urgente nunca puede tener más tiempo.
        ordered = sorted(SsvcDecision, key=lambda d: d.rank)
        hours = [self.deadlines[d].fix_hours for d in ordered]
        if hours != sorted(hours, reverse=True):
            raise ValueError("los plazos deben ser más cortos cuanto más urgente es la decisión")
        # Un tope igual o mayor que el plazo más largo no limitaría nada.
        longest = self.deadlines[SsvcDecision.TRACK].fix_hours
        for cap in self.caps:
            if cap.max_hours >= longest:
                raise ValueError(f"el tope '{cap.name}' debe ser menor que el plazo de Track")
        names = [cap.name for cap in self.caps]
        if len(names) != len(set(names)):
            raise ValueError("los nombres de los topes deben ser únicos")
        return self

    def deadline_for(self, decision: SsvcDecision, facts: RiskFacts) -> DeadlineResult:
        """Plazo final: el de la decisión SSVC, limitado por los topes que apliquen.

        Un tope solo puede acortar el plazo, nunca alargarlo.
        """
        base = self.deadlines[decision]
        hours = base.fix_hours
        basis = [f"ssvc:{decision.value}"]
        for cap in self.caps:
            if cap.when.matches(facts) and cap.max_hours < hours:
                hours = cap.max_hours
                basis = [f"ssvc:{decision.value}", f"cap:{cap.name}"]
        mitigate = base.mitigate_hours
        if mitigate is not None and mitigate > hours:
            mitigate = hours
        return DeadlineResult(fix_hours=hours, mitigate_hours=mitigate, basis=basis)

    def requires_forensic_triage(self, facts: RiskFacts) -> bool:
        """True si hay que buscar indicios de compromiso además de corregir."""
        return any(condition.matches(facts) for condition in self.forensic_triage_when)


class LoadedPolicy(BaseModel):
    policy: Policy
    version: str  # sha256 corto del contenido canónico
    path: str


def load_policy(path: str | Path = DEFAULT_POLICY_PATH) -> LoadedPolicy:
    path = Path(path)
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    policy = Policy.model_validate(raw)
    canonical = json.dumps(policy.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
    version = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:12]
    return LoadedPolicy(policy=policy, version=version, path=str(path))
