"""PR de corrección automático (L1): el pipeline deja el cambio hecho; el equipo revisa y fusiona.

Solo para casos que califican (todas las condiciones):
- riesgo Low o Medium (SSVC Track o Track*, autonomía L1) y abiertos;
- carril de código, con una versión corregida que **existe en el registro** del ecosistema;
- sin sospecha de manipulación ni fuentes contradictorias ni otra razón para pedir a una persona;
- el manifiesto (package.json o requirements.txt) declara el paquete con la versión vulnerable.

Controles (P3 del documento de diseño):
- **El cambio lo escribe el código**, no la IA: se reemplaza la versión en el manifiesto. La IA,
  si analizó el caso, solo aporta texto a la descripción, escapado.
- **Fusión automática solo para cambios estándar preaprobados** (ISO 27002 8.32): riesgo Low o Medium
  **y** parche semver (1.2.0 → 1.2.1) **y** CI obligatorio en verde. El auto-merge de GitHub fusiona
  solo cuando los checks obligatorios pasan; si el CI falla, el PR queda para el equipo. Saltos
  menores o mayores siempre los revisa una persona. Requiere la rama protegida (AUTO_MERGE_ENABLED).
- **Runbook:** cuando el PR se fusiona, queda escrito qué funcionó (runbooks.py).
- **Idempotente:** una rama por caso y versión (`vulnpipe/fix-<fingerprint>-<versión>`); si ya hay
  un PR abierto para esa rama, no se abre otro.
- Token aparte del de issues, con permisos solo de Contents y Pull requests en este repositorio.
"""

from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from vulnpipe.models import AutonomyLevel, GroupState
from vulnpipe.tickets import GitHubClient, md_escape

ELIGIBLE_DECISIONS = {"track", "track*"}


def change_type(old: str, new: str) -> str | None:
    """patch | minor | major según semver (x.y.z). None si las versiones no son comparables."""
    try:
        o = [int(x) for x in old.split("-")[0].split(".")[:3]]
        n = [int(x) for x in new.split("-")[0].split(".")[:3]]
    except ValueError:
        return None
    if len(o) != 3 or len(n) != 3 or n <= o:
        return None
    if n[0] != o[0]:
        return "major"
    return "minor" if n[1] != o[1] else "patch"


@dataclass
class FixPlan:
    group_id: str
    package: str
    from_version: str
    to_version: str
    manifest: str  # ruta relativa al repositorio de GitHub
    new_content: str
    branch: str
    title: str
    body: str
    change: str | None = None

    @property
    def standard_change(self) -> bool:
        """Cambio estándar preaprobado: solo un parche semver puede fusionarse sin una persona."""
        return self.change == "patch"


def eligibility(state: GroupState, registry: dict[str, dict[str, list[str]]]) -> str | None:
    """None si el caso califica; si no, el motivo (queda en el log)."""
    d = state.last_decision
    if not state.is_open or state.fix_pr:
        return "cerrado o con PR ya abierto"
    if state.ssvc_decision.value not in ELIGIBLE_DECISIONS or state.autonomy_level is not AutonomyLevel.L1:
        return "riesgo High o Critical, o requiere aprobación (L2/L3)"
    if state.lane is None or state.lane.value != "code":
        return "no es del carril de código"
    if state.manipulation_suspected or state.needs_human:
        return "requiere una persona"
    package, fixed = d.get("package_name"), d.get("fixed_version")
    if not package or not fixed or not d.get("package_version"):
        return "sin versión corregida conocida"
    published = {v for eco in registry.values() if isinstance(eco, dict) for v in eco.get(package, [])}
    if fixed not in published:
        return f"la versión {fixed} no está publicada en el registro"
    return None


def _bump_package_json(text: str, package: str, old: str, new: str) -> str | None:
    data = json.loads(text)
    changed = False
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        spec = (data.get(section) or {}).get(package)
        if spec is None:
            continue
        prefix = re.match(r"^[\^~>=<]*", spec).group(0)
        if spec[len(prefix) :] != old:
            return None  # el manifiesto ya no declara la versión vulnerable: no se toca
        data[section][package] = prefix + new
        changed = True
    return json.dumps(data, ensure_ascii=False, indent=2) + "\n" if changed else None


def _bump_requirements(text: str, package: str, old: str, new: str) -> str | None:
    pattern = re.compile(rf"^({re.escape(package)}\s*==\s*){re.escape(old)}(\s*(#.*)?)$", re.M | re.I)
    if not pattern.search(text):
        return None
    return pattern.sub(rf"\g<1>{new}\g<2>", text)


def plan_fix(state: GroupState, repos_dir: Path, repo_prefix: str = "data/repos") -> FixPlan | None:
    """Prepara el cambio en el manifiesto del repositorio del caso. None si no hay nada que cambiar."""
    d = state.last_decision
    repo, package = d.get("repo") or d.get("root_cause"), d.get("package_name")
    old, new = d.get("package_version"), d.get("fixed_version")
    repo_dir = repos_dir / (repo or "")
    if not repo or not repo_dir.is_dir():
        return None
    for name, bump in (("package.json", _bump_package_json), ("requirements.txt", _bump_requirements)):
        path = repo_dir / name
        if not path.is_file():
            continue
        new_content = bump(path.read_text(encoding="utf-8"), package, old, new)
        if new_content is None:
            continue
        draft = (state.ai_analysis.get("remediation") or {}).get("output") or {}
        change = change_type(old, new)
        merge_note = (
            "- **Cambio estándar preaprobado** (parche semver, riesgo bajo): se fusiona solo cuando el CI "
            "obligatorio pasa. Si falla, queda para el equipo."
            if change == "patch"
            else f"- Salto de versión **{change or 'no comparable'}**: lo revisa y fusiona el equipo."
        )
        cve = state.cve or d.get("cwe") or "vulnerabilidad"
        body = [
            f"Corrección automática de **{md_escape(cve)}** en `{package}` (caso `{state.group_id}`).",
            "",
            f"- Cambio: `{package}` {old} → **{new}** en `{repo}/{name}` (versión verificada en el registro).",
            f"- Riesgo: **{'Low' if state.ssvc_decision.value == 'track' else 'Medium'}** "
            f"(SSVC {state.ssvc_decision.value}, fila {state.ssvc_row}) · dueño: {md_escape(state.owner)}.",
            "- El cambio lo escribió el pipeline (no la IA).",
            merge_note,
        ]
        if draft.get("test_plan"):
            body.append(f"- Plan de prueba sugerido por la IA: {md_escape(draft['test_plan'][:400])}")
        body += ["", f"<!-- vulnpipe:fix-pr fingerprint={state.fingerprint} -->"]
        return FixPlan(
            group_id=state.group_id,
            package=package,
            from_version=old,
            to_version=new,
            manifest=f"{repo_prefix}/{repo}/{name}",
            new_content=new_content,
            branch=f"vulnpipe/fix-{state.fingerprint}-{new}",
            title=f"fix(deps): {package} {old} → {new} ({cve}) [vulnpipe]",
            body="\n".join(body),
            change=change,
        )
    return None


class GitHubPullRequests:
    """Abre el PR por la API REST: rama desde la base, commit del manifiesto y PR."""

    def __init__(self, client: GitHubClient, repo: str, base: str = "main") -> None:
        self.client, self.repo, self.base = client, repo, base

    def open(self, plan: FixPlan) -> tuple[dict, bool]:
        """Devuelve (PR, creado). Si ya existe un PR abierto para la rama, lo reutiliza."""
        owner = self.repo.split("/")[0]
        existing = self.client.request("GET", f"/repos/{self.repo}/pulls?state=open&head={owner}:{plan.branch}")
        if existing:
            return existing[0], False
        base_sha = self.client.request("GET", f"/repos/{self.repo}/git/ref/heads/{self.base}")["object"]["sha"]
        try:
            self.client.request("POST", f"/repos/{self.repo}/git/refs",
                                {"ref": f"refs/heads/{plan.branch}", "sha": base_sha})  # fmt: skip
        except Exception as exc:  # noqa: BLE001 - la rama puede existir de un intento anterior
            if "422" not in str(exc) and "Reference already exists" not in str(exc):
                raise
        current = self.client.request("GET", f"/repos/{self.repo}/contents/{plan.manifest}?ref={plan.branch}")
        self.client.request(
            "PUT",
            f"/repos/{self.repo}/contents/{plan.manifest}",
            {
                "message": plan.title,
                "content": base64.b64encode(plan.new_content.encode()).decode(),
                "sha": current["sha"],
                "branch": plan.branch,
            },
        )
        pr = self.client.request(
            "POST",
            f"/repos/{self.repo}/pulls",
            {"title": plan.title, "head": plan.branch, "base": self.base, "body": plan.body},
        )
        return pr, True

    def enable_auto_merge(self, pr: dict) -> None:
        """Auto-merge de GitHub: fusiona SOLO cuando los checks obligatorios de la rama pasan."""
        query = (
            "mutation($id: ID!) { enablePullRequestAutoMerge(input: {pullRequestId: $id, mergeMethod: SQUASH}) "
            "{ pullRequest { number } } }"
        )
        result = self.client.request("POST", "/graphql", {"query": query, "variables": {"id": pr["node_id"]}})
        if isinstance(result, dict) and result.get("errors"):
            raise RuntimeError(f"auto-merge rechazado: {result['errors'][0].get('message')}")

    def get(self, url: str) -> dict:
        return self.client.request("GET", f"/repos/{self.repo}/pulls/{url.rstrip('/').rsplit('/', 1)[-1]}")


@dataclass
class FixResult:
    state: GroupState
    url: str
    created: bool
    auto_merge: bool


def open_fix_prs(
    states: list[GroupState],
    prs: GitHubPullRequests,
    *,
    repos_dir: Path,
    registry: dict[str, dict[str, list[str]]],
    auto_merge: bool = False,
) -> list[FixResult]:
    """Abre los PR de los casos que califican y, si es un cambio estándar, activa el auto-merge."""
    results: list[FixResult] = []
    for state in states:
        if eligibility(state, registry) is not None:
            continue
        plan = plan_fix(state, repos_dir)
        if plan is None:
            continue
        pr, created = prs.open(plan)
        merging = bool(pr.get("auto_merge"))
        # También para un PR que ya existía (p. ej. abierto antes de proteger la rama).
        if auto_merge and plan.standard_change and not merging:
            prs.enable_auto_merge(pr)
            merging = True
        url = pr["html_url"]
        results.append(FixResult(state.model_copy(update={"fix_pr": url}), url, created, merging))
    return results


def ensure_auto_merge(states: list[GroupState], prs: GitHubPullRequests) -> list[str]:
    """Activa el auto-merge en PR de corrección YA abiertos que son cambio estándar (parche semver).

    Caso típico: el PR se abrió antes de proteger la rama (AUTO_MERGE_ENABLED=false) y luego se
    habilitó. `open_fix_prs` ya no los considera (el caso tiene `fix_pr`), así que se revisan aquí.
    """
    enabled = []
    for state in states:
        d = state.last_decision
        if not state.is_open or not state.fix_pr:
            continue
        if change_type(d.get("package_version") or "", d.get("fixed_version") or "") != "patch":
            continue
        pr = prs.get(state.fix_pr)
        if pr.get("state") != "open" or pr.get("merged") or pr.get("auto_merge"):
            continue
        prs.enable_auto_merge(pr)
        enabled.append(state.fix_pr)
    return enabled


def record_merges(states: list[GroupState], prs: GitHubPullRequests, book, *, ecosystems: dict[str, str]) -> list:
    """PR de corrección fusionados → runbook. Casos ya `fixed` con runbook → runbook confirmado."""
    from vulnpipe.runbooks import Runbook

    new = []
    for state in states:
        d = state.last_decision
        if state.vex_status.value == "fixed":
            book.confirm(state.group_id)
        if not state.fix_pr or book.has_pr(state.fix_pr):
            continue
        pr = prs.get(state.fix_pr)
        if not pr.get("merged"):
            continue
        package, old, newv = d.get("package_name"), d.get("package_version"), d.get("fixed_version")
        draft = (state.ai_analysis.get("remediation") or {}).get("output") or {}
        runbook = Runbook(
            id=f"RB-{package}-{newv}",
            package=package,
            ecosystem=ecosystems.get(package),
            from_version=old,
            to_version=newv,
            change=change_type(old, newv) or "desconocido",
            vulnerabilities=[v for v in [state.cve or d.get("cwe")] if v],
            cases=[state.group_id],
            steps=[
                f"Actualizar {package} de {old} a {newv} en el manifiesto del servicio ({d.get('repo')}).",
                "Correr el CI obligatorio (tests, lint, plantillas, demo y gitleaks).",
                "Fusionar con el CI en verde y desplegar por el flujo normal del equipo.",
                "Confirmar con el re-escaneo: el hallazgo ya no aparece → VEX fixed.",
            ],
            validated_by="CI obligatorio en verde antes de la fusión",
            pr=state.fix_pr,
            merged_at=pr.get("merged_at"),
            merged_automatically=pr.get("auto_merge") is not None,
            confirmed_by_rescan=state.vex_status.value == "fixed",
            test_plan=draft.get("test_plan"),
        )
        if book.add(runbook):
            new.append(runbook)
    return new


def describe(results: list[FixResult]) -> list[dict[str, Any]]:
    return [
        {"group_id": r.state.group_id, "url": r.url, "created": r.created, "auto_merge": r.auto_merge} for r in results
    ]
