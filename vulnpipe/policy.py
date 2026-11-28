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

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from vulnpipe.models import MissionPrevalence, SsvcDecision

DEFAULT_POLICY_PATH = Path(__file__).resolve().parent.parent / "config" / "policy.yaml"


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


class AiPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    provider: str = "offline"
    max_calls_per_run: int = Field(ge=0)
    max_tokens: int = Field(gt=0)
    only_for: list[str]


class Heartbeat(BaseModel):
    model_config = ConfigDict(extra="forbid")

    max_silence_hours: int = Field(gt=0)


class Policy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: int
    sources_allowed: list[str] = Field(min_length=1)
    deadlines: dict[SsvcDecision, Deadline]
    escalation: Escalation
    risk_acceptance: RiskAcceptance
    epss_reassess_threshold: float = Field(ge=0, le=1)
    mission_by_function: dict[str, MissionPrevalence]
    lane_owner: dict[str, str]
    default_owner: str
    heartbeat: Heartbeat
    ai: AiPolicy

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
        return self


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
