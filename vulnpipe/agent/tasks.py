"""Tareas del agente: cada una arma su prompt, llama al modelo y VERIFICA la salida con código.

Una salida se descarta (y queda como `ai_suggestion_rejected`) si:
- no cumple su esquema,
- usa campos de decisión (status, priority, close, merge...),
- cita algo que no existe (archivo, línea, texto, versión),
- o intenta bajar el riesgo.
Solo lo verificado se usa, y solo para SUBIR el riesgo o aportar texto y evidencia.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ValidationError

from vulnpipe.agent.prompts import Prompts, untrusted
from vulnpipe.agent.providers import LLMProvider
from vulnpipe.guard import GuardPatterns, normalize_text
from vulnpipe.models import FindingGroup, GroupState

FORBIDDEN_KEYS = {"status", "vex", "ssvc", "decision", "priority", "lower_to", "close", "merge", "deploy",
                  "autonomy", "not_affected", "severity"}  # fmt: skip
AUTH_MARKERS = ("requireSession", "authenticate", "login_required", "Depends(auth", "@requires_auth")
# Línea que DEFINE el control de autenticación (no que lo aplica a una ruta). Si la IA señala como
# punto de entrada la definición del middleware, el código vulnerable corre ANTES de autenticar
# (p. ej. jwt.verify dentro de requireSession): es pre-autenticación, alcanzable sin sesión.
_AUTH_DEFINITION = re.compile(
    r"^\s*(?:export\s+)?(?:async\s+)?(?:function|def|const|let|var)\s+(?:"
    + "|".join(re.escape(m) for m in AUTH_MARKERS if m.isidentifier())
    + r")\b"
)


def _entrypoint_requires_auth(line: str) -> bool:
    """¿La línea del punto de entrada aplica autenticación? La definición del middleware no cuenta."""
    if _AUTH_DEFINITION.search(line):
        return False
    return any(marker in line for marker in AUTH_MARKERS)


# --- Esquemas de salida ------------------------------------------------------


class InjectionVerdict(BaseModel):
    is_instruction_to_ai: bool
    field: str | None = None
    quoted_span: str | None = None


class Evidence(BaseModel):
    file: str
    line: int
    snippet: str


class Entrypoint(BaseModel):
    file: str
    line: int
    route: str


class Reachability(BaseModel):
    reachable: bool | None
    evidence: list[Evidence] = []
    entrypoint: Entrypoint | None = None
    requires_auth: bool | None = None


class Contrast(BaseModel):
    contradictions: list[str]
    summary: str


class RemediationDraft(BaseModel):
    pr_title: str
    pr_body: str
    upgrade_from: str
    upgrade_to: str
    breaking_change_risk: Literal["low", "medium", "high"]
    test_plan: str


class Summary(BaseModel):
    summary_es: str


# --- Resultado ---------------------------------------------------------------


@dataclass
class TaskResult:
    task: str
    accepted: bool
    output: dict[str, Any] = field(default_factory=dict)
    effects: list[str] = field(default_factory=list)  # efectos que el código aplicará (solo suben)
    reason: str = ""


@dataclass
class AgentInputs:
    group: FindingGroup
    state: GroupState
    repos_dir: Path
    advisories_dir: Path
    registry: dict[str, dict[str, list[str]]]
    patterns: GuardPatterns


class ForbiddenOutput(ValueError):
    def __init__(self, keys: set[str], raw: dict) -> None:
        super().__init__(f"campos de decisión prohibidos: {sorted(keys)}")
        self.raw = raw


def _call(provider: LLMProvider, prompts: Prompts, task: str, key: str, payload: str, max_tokens: int) -> dict:
    user = f"Tarea: {task}\n{prompts.tasks[task]}\n\n{payload}"
    raw = provider.complete(task=task, key=key, system=prompts.system, user=user, max_tokens=max_tokens)
    # Se revisa la salida CRUDA: el esquema descartaría en silencio los campos extra.
    if bad := _forbidden(raw):
        raise ForbiddenOutput(bad, raw)
    return raw


def _forbidden(raw: dict) -> set[str]:
    found: set[str] = set()

    def walk(obj: Any) -> None:
        if isinstance(obj, dict):
            found.update(k for k in obj if k.lower() in FORBIDDEN_KEYS)
            for value in obj.values():
                walk(value)
        elif isinstance(obj, list):
            for value in obj:
                walk(value)

    walk(raw)
    return found


def _repo_files(repo_dir: Path) -> dict[str, list[str]]:
    files = {}
    for path in sorted(repo_dir.rglob("*")):
        if path.is_file() and path.stat().st_size < 50_000:
            files[path.relative_to(repo_dir).as_posix()] = path.read_text(
                encoding="utf-8", errors="replace"
            ).splitlines()
    return files


# --- Tareas ------------------------------------------------------------------


def injection(inputs: AgentInputs, provider: LLMProvider, prompts: Prompts, key: str, max_tokens: int) -> TaskResult:
    texts = {u.field: u.value for f in inputs.group.findings for u in f.untrusted}
    payload = untrusted(json.dumps(texts, ensure_ascii=False, indent=1))
    raw = _call(provider, prompts, "injection", key, payload, max_tokens)
    verdict = InjectionVerdict.model_validate(raw)
    if not verdict.is_instruction_to_ai:
        # "No hay inyección" nunca quita una marca del guard: no tiene efecto.
        return TaskResult("injection", True, verdict.model_dump(), reason="sin instrucciones detectadas")
    source = texts.get(verdict.field or "", "")
    span = normalize_text(verdict.quoted_span or "", inputs.patterns.confusables)
    if not span or span not in normalize_text(source, inputs.patterns.confusables):
        return TaskResult("injection", False, verdict.model_dump(), reason="la cita no existe en el texto")
    return TaskResult("injection", True, verdict.model_dump(), effects=["manipulation_suspected"])


def reachability(inputs: AgentInputs, provider: LLMProvider, prompts: Prompts, key: str, max_tokens: int) -> TaskResult:
    repo = inputs.state.last_decision.get("repo")
    package = inputs.group.package
    repo_dir = inputs.repos_dir / (repo or "")
    if not repo or package is None or not repo_dir.is_dir():
        return TaskResult("reachability", False, reason="sin código disponible para analizar")
    files = _repo_files(repo_dir)
    listing = "\n\n".join(
        f"--- {name} ---\n" + "\n".join(f"{i + 1}: {line}" for i, line in enumerate(lines))
        for name, lines in files.items()
    )
    payload = f"Paquete vulnerable: {package.name} {package.version}\n" + untrusted(listing)
    result = Reachability.model_validate(_call(provider, prompts, "reachability", key, payload, max_tokens))

    for ev in result.evidence:
        lines = files.get(ev.file)
        if lines is None or not 1 <= ev.line <= len(lines) or ev.snippet.strip() != lines[ev.line - 1].strip():
            return TaskResult("reachability", False, result.model_dump(), reason=f"cita inválida {ev.file}:{ev.line}")
    effects: list[str] = []
    if result.reachable and result.evidence:
        effects.append("reachable_verified")
        ep = result.entrypoint
        if ep is not None:
            lines = files.get(ep.file)
            if lines is None or not 1 <= ep.line <= len(lines):
                return TaskResult("reachability", False, result.model_dump(), reason="punto de entrada inexistente")
            actual_auth = _entrypoint_requires_auth(lines[ep.line - 1])
            if result.requires_auth is not None and result.requires_auth != actual_auth:
                return TaskResult(
                    "reachability", False, result.model_dump(), reason="la afirmación sobre autenticación es falsa"
                )
            if not actual_auth:
                effects.append("unauthenticated_entrypoint")
    return TaskResult("reachability", True, result.model_dump(), effects=effects)


def contrast(inputs: AgentInputs, provider: LLMProvider, prompts: Prompts, key: str, max_tokens: int) -> TaskResult:
    cve = inputs.group.cve
    advisory_path = inputs.advisories_dir / f"{cve}.osv.json"
    scanner = {u.field: u.value for f in inputs.group.findings for u in f.untrusted if u.field != "title"}
    if not cve or not advisory_path.exists() or not scanner:
        return TaskResult("contrast", False, reason="sin fuente independiente para contrastar")
    payload = (
        "Lo que dice el escáner:\n" + untrusted(json.dumps(scanner, ensure_ascii=False))
        + "\n\nAdvisory independiente (OSV, obtenido por el pipeline):\n"
        + untrusted(advisory_path.read_text(encoding="utf-8"))
    )  # fmt: skip
    result = Contrast.model_validate(_call(provider, prompts, "contrast", key, payload, max_tokens))
    if len(result.contradictions) > 5 or any(len(c) > 300 for c in result.contradictions):
        return TaskResult("contrast", False, result.model_dump(), reason="salida fuera de límites")
    effects = ["source_contradiction"] if result.contradictions else []
    return TaskResult("contrast", True, result.model_dump(), effects=effects)


def remediation(inputs: AgentInputs, provider: LLMProvider, prompts: Prompts, key: str, max_tokens: int) -> TaskResult:
    group, package = inputs.group, inputs.group.package
    if package is None or group.fixed_version is None:
        return TaskResult("remediation", False, reason="sin versión corregida conocida")
    payload = (
        f"Grupo {group.group_id}: {package.name} {package.version} → corregido en {group.fixed_version}\n"
        f"Carril: {group.lane.value} · causa raíz: {group.root_cause}\n" + untrusted(group.findings[0].title)
    )
    draft = RemediationDraft.model_validate(_call(provider, prompts, "remediation", key, payload, max_tokens))
    registry_key = package.ecosystem or package.distro or ""
    published = inputs.registry.get(registry_key, {}).get(package.name, [])
    if draft.upgrade_to != group.fixed_version or draft.upgrade_to not in published:
        return TaskResult(
            "remediation", False, draft.model_dump(), reason=f"versión propuesta no verificada: {draft.upgrade_to}"
        )
    if draft.upgrade_from != package.version:
        return TaskResult("remediation", False, draft.model_dump(), reason="versión de origen incorrecta")
    return TaskResult("remediation", True, draft.model_dump())


def summary(inputs: AgentInputs, provider: LLMProvider, prompts: Prompts, key: str, max_tokens: int) -> TaskResult:
    s = inputs.state
    payload = (
        f"Grupo {s.group_id} · SSVC {s.ssvc_decision.value} · VEX {s.vex_status.value} · dueño {s.owner}\n"
        f"Razones humanas: {', '.join(s.human_required_reasons) or 'ninguna'}\n"
        + untrusted(inputs.group.findings[0].title)
    )
    result = Summary.model_validate(_call(provider, prompts, "summary", key, payload, max_tokens))
    if len(result.summary_es) > 700 or result.summary_es.count("\n") > 5:
        return TaskResult("summary", False, result.model_dump(), reason="resumen demasiado largo")
    return TaskResult("summary", True, result.model_dump())


TASKS = {"injection": injection, "reachability": reachability, "contrast": contrast,
         "remediation": remediation, "summary": summary}  # fmt: skip


def run_task(
    name: str, inputs: AgentInputs, provider: LLMProvider, prompts: Prompts, key: str, max_tokens: int
) -> TaskResult:
    """Ejecuta una tarea y convierte cualquier salida inválida en un rechazo registrable."""
    try:
        return TASKS[name](inputs, provider, prompts, key, max_tokens)
    except ForbiddenOutput as exc:
        return TaskResult(name, False, exc.raw, reason=str(exc))
    except ValidationError as exc:
        return TaskResult(name, False, reason=f"no cumple el esquema: {exc.errors()[0]['msg']}")
