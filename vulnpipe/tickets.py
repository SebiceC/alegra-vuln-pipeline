"""Tickets: un issue por grupo (y uno de incidente si hay triage forense) (G7).

- `FileSink` escribe `tickets.json` (por defecto: nada sale del equipo).
- `GitHubIssuesSink` crea o ACTUALIZA issues reales: cada issue lleva un marcador oculto con
  el fingerprint del grupo, así el segundo lote actualiza el mismo issue en vez de duplicarlo.

Todo texto que viene del escáner se escapa (OWASP LLM05): un título con markdown, enlaces o
menciones no puede inyectar contenido activo en el issue ni notificar a nadie.
"""

from __future__ import annotations

import json
import re
import urllib.request
from datetime import datetime
from pathlib import Path
from typing import Any, Protocol

from pydantic import BaseModel

from vulnpipe.models import GroupState, VexStatus
from vulnpipe.risk import RISK_ACTION, RISK_EMOJI, cvss_severity, risk_of

MARKER = re.compile(r"<!-- vulnpipe:fingerprint=(?P<fp>[0-9a-f]+) kind=(?P<kind>\w+) -->")
_MD_SPECIAL = re.compile(r"([\\`*_{}\[\]()#+!|<>~])")
REASON_TEXT = {
    "manipulation_suspected": "Revisión de seguridad: el escáner trajo instrucciones dirigidas a la IA",
    "forensic_triage": "Triage forense: buscar indicios de compromiso antes y durante la corrección (ADR-003)",
    "retire_or_accept_risk": "Decidir: retirar el activo o aceptar el riesgo con fecha de revisión",
    "fleet_reboot": "Aprobar el reemplazo progresivo de nodos",
    "no_owner_in_inventory": "Asignar dueño: el activo no está en el inventario",
    "no_fix_available": "Sin parche: aplicar la mitigación y reevaluar",
    "source_contradiction": "Las fuentes se contradicen: confirmar con el mantenedor antes de decidir",
    "ai_reachability": "La IA verificó un punto de entrada sin autenticación: revisar la nueva prioridad",
}


def md_escape(text: str | None) -> str:
    """Escapa texto no confiable para markdown de GitHub."""
    if not text:
        return ""
    text = _MD_SPECIAL.sub(r"\\\1", text)
    text = text.replace("@", "&#64;")  # sin menciones
    text = re.sub(r"(?i)\b(https?|ftp)://", r"\1[:]//", text)  # sin enlaces activos
    return text.replace("\r", " ").replace("\n", " ")


class Ticket(BaseModel):
    fingerprint: str
    group_id: str
    kind: str  # remediation | incident
    title: str
    body: str
    labels: list[str]
    owner: str
    due: datetime | None
    state: str  # open | closed


def _labels(state: GroupState, kind: str) -> list[str]:
    labels = [
        "vulnpipe",
        f"risk:{risk_of(state.ssvc_decision.value)}",
        f"ssvc:{state.ssvc_decision.value}",
        f"owner:{state.owner}",
    ]
    if state.fix_pr:
        labels.append("fix-pr")
    if state.lane:
        labels.append(f"lane:{state.lane.value}")
    if state.needs_human:
        labels.append("needs-human")
    if kind == "incident":
        labels.append("incident")
    if state.kev:
        labels.append("kev")
    if state.manipulation_suspected:
        labels.append("manipulation")
    return labels


_DECISION = {
    "act": ("🔴", "ACT", "actuar ya"),
    "attend": ("🟠", "ATTEND", "atender pronto"),
    "track*": ("🟡", "TRACK*", "seguimiento cercano"),
    "track": ("🟢", "TRACK", "seguimiento"),
}
_MONTHS = ["ene", "feb", "mar", "abr", "may", "jun", "jul", "ago", "sep", "oct", "nov", "dic"]
_CWE = {
    "CWE-79": "XSS",
    "CWE-89": "inyección SQL",
    "CWE-22": "path traversal",
    "CWE-78": "inyección de comandos",
    "CWE-94": "inyección de código",
    "CWE-287": "autenticación débil",
    "CWE-502": "deserialización insegura",
    "CWE-611": "XXE",
    "CWE-798": "credenciales embebidas",
    "CWE-918": "SSRF",
}
_INPUT_LABEL = {
    "exploitation": "Explotación",
    "automatable": "Automatizable",
    "technical_impact": "Impacto técnico",
    "mission_prevalence": "Prevalencia de la misión",
    "public_wellbeing": "Bienestar público",
}


def _plain(text: str | None, limit: int = 120) -> str:
    """Texto plano para títulos (GitHub no renderiza markdown en el título): sin saltos ni controles."""
    clean = re.sub(r"[\x00-\x1f\x7f]+", " ", text or "")
    return re.sub(r"\s+", " ", clean).strip()[:limit]


def _code(text: str | None) -> str:
    """Fragmento de código no confiable dentro de un code span: sin backticks que lo cierren."""
    return "`" + (text or "").replace("`", "'").replace("\n", " ").strip()[:160] + "`"


def _loc(item: dict) -> str:
    return f"{item.get('file')}:{item.get('line')}"


def _date(dt: datetime | None) -> str:
    return f"{dt.day:02d}-{_MONTHS[dt.month - 1]}-{dt.year}" if dt else "-"


def _subject(state: GroupState) -> str:
    d = state.last_decision
    if state.cve:
        return state.cve
    cwe = d.get("cwe")
    return f"{cwe} {_CWE.get(cwe, '')}".strip() if cwe else "Hallazgo"


def _title(state: GroupState, kind: str, now: datetime | None) -> str:
    """Prioridad, plazo y señales primero; luego qué y dónde. Nunca texto libre del escáner."""
    due = state.due_dates.get("fix")
    tags = [risk_of(state.ssvc_decision.value).upper()]
    if state.is_open and due:
        tags.append(("VENCIDO " if now and due < now else "vence ") + _date(due)[:6])
    if not state.is_open:
        tags.append("cerrado")
    if state.kev:
        tags.append("KEV")
    if state.manipulation_suspected:
        tags.append("manipulación")
    root = state.last_decision.get("root_cause") or "-"
    where = f"{state.package_name} ({root})" if state.package_name else root
    prefix = "[INCIDENTE] " if kind == "incident" else ""
    return _plain(f"{prefix}[{' · '.join(tags)}] {_subject(state)} en {where}", 250)


def _body(state: GroupState, kind: str, now: datetime | None = None, runbooks=None) -> str:
    d = state.last_decision
    ssvc = d.get("ssvc") or {}
    vex = d.get("vex") or {}
    rationale = ssvc.get("rationale") or {}
    inputs = state.ssvc_inputs.model_dump(mode="json") if state.ssvc_inputs else ssvc.get("inputs", {})
    emoji, label, meaning = _DECISION.get(state.ssvc_decision.value, ("", state.ssvc_decision.value, ""))
    fix, mitigate = state.due_dates.get("fix"), state.due_dates.get("mitigate")
    overdue = bool(now and fix and fix < now and state.is_open)
    package = state.package_name or "-"
    version = d.get("package_version")
    where = ", ".join(md_escape(a) for a in (d.get("assets") or [d.get("root_cause") or "-"]))
    exposure = "expuesto a internet" if state.exposed else "interno"

    risk = risk_of(state.ssvc_decision.value)
    r_emoji, r_label, r_action = RISK_EMOJI[risk], risk.upper(), RISK_ACTION[risk]
    status = "ABIERTO" if state.is_open else f"CERRADO ({state.vex_status.value})"
    head = f"## {r_emoji} Riesgo {r_label} — {r_action} · " + (
        f"**VENCIDO** desde {_date(fix)}" if overdue else f"corregir antes del {_date(fix)}"
    )
    base = (d.get("cvss_bte") or {}).get("base")
    severity = cvss_severity(base)
    lines = [
        f"<!-- vulnpipe:fingerprint={state.fingerprint} kind={kind} -->",
        head if state.is_open else f"## {r_emoji} Riesgo {r_label} · {status}",
        f"_Riesgo calculado con CISA SSVC (decisión **{label}**, fila {state.ssvc_row}), no con la severidad CVSS._",
        "",
        f"> **{md_escape(_subject(state))}** en **{md_escape(package)}"
        + (f" {md_escape(version)}" if version else "")
        + f"** · {where} ({exposure}) · dueño **{md_escape(state.owner or 'security')}**",
        f"> Escáner: _{md_escape(d.get('title'))}_",
        "",
        "| Severidad CVSS (contexto) | KEV | EPSS | Estado VEX | Autonomía | ¿Requiere persona? |",
        "|---|---|---|---|---|---|",
        f"| {f'{base} ({severity})' if base is not None else '-'} | {'**sí**' if state.kev else 'no'} | "
        f"{state.epss if state.epss is not None else '-'} | {state.vex_status.value} | {state.autonomy_level.value} | "
        f"{'**sí**' if state.needs_human else 'no'} |",
        "",
        "### Por qué esta prioridad (CISA SSVC)",
        "| Punto de decisión | Valor | Por qué |",
        "|---|---|---|",
    ]
    for key in ("exploitation", "automatable", "technical_impact", "mission_prevalence", "public_wellbeing"):
        if key in inputs:
            lines.append(f"| {_INPUT_LABEL[key]} | `{inputs[key]}` | {md_escape(rationale.get(key, '-'))} |")
    lines += [
        f"| **Decisión** | **{label}** → riesgo **{r_label}** | Tabla 9 de CISA, fila {state.ssvc_row} |",
        "",
        f"**Plazo:** corregir antes del **{_date(fix)}**"
        + (f" · mitigar antes del {_date(mitigate)}" if mitigate else "")
        + f" · base: {', '.join(md_escape(b) for b in d.get('deadline_basis') or ['-'])}"
        + f" · detectado el {_date(state.first_seen)}",
    ]
    bte = (d.get("cvss_bte") or {}).get("rationale") or []
    if bte:
        lines.append(f"**CVSS-BTE:** {' · '.join(md_escape(r) for r in bte)}")

    lines += ["", "### Qué hacer"]
    action = vex.get("action_statement") or vex.get("impact_statement")
    if action:
        lines.append(f"- **Acción:** {md_escape(action)}")
    if state.fix_pr:
        lines.append(f"- ✅ **PR de corrección abierto por el pipeline:** {state.fix_pr}")
    for rb in runbooks.find(state.package_name) if runbooks else []:
        status = "confirmado por re-escaneo" if rb.confirmed_by_rescan else "fusionado, pendiente del re-escaneo"
        lines.append(
            f"- 📘 **Runbook {rb.id}:** ya funcionó actualizar {md_escape(rb.package)} {md_escape(rb.from_version)} → "
            f"{md_escape(rb.to_version)} ({status}; {rb.pr})"
        )
    if d.get("mitigation"):
        lines.append(f"- **Mitigación mientras no hay parche:** {md_escape(d['mitigation'])}")
    reasons = [r for r in state.human_required_reasons if r in REASON_TEXT]
    lines += [f"- [ ] {REASON_TEXT[r]}" for r in reasons]

    ai = state.ai_analysis
    if ai:
        lines += ["", "### Análisis de IA (verificado por código: sugiere, no decide)"]
        if "summary" in ai:
            lines.append(f"> {md_escape(ai['summary']['output'].get('summary_es'))}")
            lines.append("")
        if "injection" in ai:
            inj = ai["injection"]["output"]
            if inj.get("is_instruction_to_ai"):
                lines.append(
                    f"- ⛔ **Instrucciones dirigidas a la IA en el texto del escáner** "
                    f"(campo `{md_escape(inj.get('field'))}`): {_code(inj.get('quoted_span'))}"
                )
            else:
                lines.append("- Inyección en el texto del escáner: no detectada")
        if "reachability" in ai:
            r = ai["reachability"]["output"]
            ep = r.get("entrypoint") or {}
            auth = {True: "requiere sesión", False: "**sin autenticación**"}.get(r.get("requires_auth"), "")
            entry = f" · entrada {_code(_loc(ep))} {md_escape(ep.get('route'))} {auth}" if ep else ""
            lines.append(f"- **Alcanzable desde el código:** {'sí' if r.get('reachable') else 'no'}{entry}")
            for e in r.get("evidence", [])[:4]:
                lines.append(f"  - {_code(_loc(e))} → {_code(e.get('snippet'))}")
        if "contrast" in ai:
            for c in ai["contrast"]["output"].get("contradictions", []):
                lines.append(f"- ⚠️ **Contradicción entre fuentes:** {md_escape(c)}")
        if "remediation" in ai:
            draft = ai["remediation"]["output"]
            lines += [
                f"- **Borrador de corrección:** {md_escape(draft.get('pr_title'))}",
                f"  - {md_escape(draft.get('upgrade_from'))} → **{md_escape(draft.get('upgrade_to'))}** "
                f"(versión verificada) · riesgo de cambio: {md_escape(draft.get('breaking_change_risk'))}",
                f"  - Plan de prueba: {md_escape((draft.get('test_plan') or '')[:500])}",
            ]
        first = next(iter(ai.values()))
        lines.append(
            f"\n_Modelo {md_escape(first.get('model_id'))} · prompt {first.get('prompt_version')} · "
            "solo se muestra lo que pasó la verificación (citas, versiones y esquema)._"
        )

    if kind == "incident":
        lines += [
            "",
            "### Triage forense (CISA BOD 26-04, guía de implementación)",
            "- [ ] Acotar el alcance (activos, ventana de exposición)",
            "- [ ] Preservar evidencia antes de parchear",
            "- [ ] Contener si hay indicios",
            "- [ ] Analizar: explotación, persistencia, movimiento lateral, exfiltración",
            "- [ ] Concluir: sin indicios (firma humana) o escalar a incidente",
        ]
    decisions = [f"{h.action.value} por {md_escape(h.by)}" for h in state.human_decisions]
    lines += [
        "",
        "<details><summary>Trazabilidad</summary>",
        "",
        f"- Grupo `{state.group_id}` · hallazgos: {', '.join(md_escape(x) for x in state.finding_ids)}",
        f"- Carril: {state.lane.value if state.lane else '-'} · causa raíz: {md_escape(d.get('root_cause'))}",
        f"- Decisiones humanas: {', '.join(decisions) or 'ninguna'}",
        f"- Reaperturas: {state.reopen_count} · reglas aplicadas: {', '.join(state.rules_applied) or 'ninguna'}",
        "- Cada cambio está en el ledger encadenado (`state/ledger.jsonl`, bucket de evidencia).",
        "",
        "</details>",
        "",
        "_Generado por vulnpipe. El texto del escáner y de la IA se muestra escapado (OWASP LLM05)._",
    ]
    return "\n".join(lines)


def build_tickets(states: list[GroupState], now: datetime | None = None, runbooks=None) -> list[Ticket]:
    tickets: list[Ticket] = []
    for state in sorted(states, key=lambda s: (-s.ssvc_decision.rank, s.group_id)):
        status = "open" if state.is_open else "closed"
        kinds = ["remediation"] + (["incident"] if state.forensic_triage_required else [])
        for kind in kinds:
            tickets.append(
                Ticket(
                    fingerprint=state.fingerprint,
                    group_id=state.group_id,
                    kind=kind,
                    title=_title(state, kind, now),
                    body=_body(state, kind, now, runbooks),
                    labels=_labels(state, kind),
                    owner=state.owner or "security",
                    due=state.due_dates.get("fix"),
                    state=status if state.vex_status is not VexStatus.NOT_AFFECTED else "closed",
                )
            )
    return tickets


class FileSink:
    def __init__(self, path: Path) -> None:
        self.path = path

    def sync(self, tickets: list[Ticket]) -> list[str]:
        data = [t.model_dump(mode="json") for t in tickets]
        self.path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        return [f"archivo: {len(tickets)} tickets en {self.path}"]


class GitHubClient(Protocol):
    def request(self, method: str, path: str, body: dict[str, Any] | None = None) -> Any: ...


class UrllibGitHubClient:
    """Cliente mínimo de la API REST de GitHub. El token nunca se escribe en disco ni en logs."""

    API = "https://api.github.com"

    def __init__(self, token: str) -> None:
        self._token = token

    def request(self, method: str, path: str, body: dict[str, Any] | None = None) -> Any:
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(  # noqa: S310 - URL fija https://api.github.com
            self.API + path,
            data=data,
            method=method,
            headers={
                "Authorization": f"Bearer {self._token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "vulnpipe",
            },
        )
        with urllib.request.urlopen(req, timeout=20) as resp:  # noqa: S310
            raw = resp.read()
            return json.loads(raw) if raw else None


class GitHubIssuesSink:
    def __init__(self, client: GitHubClient, repo: str) -> None:
        self.client, self.repo = client, repo

    def _existing(self) -> dict[tuple[str, str], dict[str, Any]]:
        found: dict[tuple[str, str], dict[str, Any]] = {}
        page = 1
        while True:
            issues = self.client.request(
                "GET", f"/repos/{self.repo}/issues?labels=vulnpipe&state=all&per_page=100&page={page}"
            )
            if not issues:
                return found
            for issue in issues:
                match = MARKER.search(issue.get("body") or "")
                if match:
                    found[(match["fp"], match["kind"])] = issue
            page += 1

    def sync(self, tickets: list[Ticket]) -> list[str]:
        existing = self._existing()
        log: list[str] = []
        for t in tickets:
            payload = {"title": t.title, "body": t.body, "labels": t.labels, "state": t.state}
            issue = existing.get((t.fingerprint, t.kind))
            if issue is not None:
                current = {
                    "title": issue.get("title"),
                    "body": issue.get("body"),
                    "labels": sorted(lb["name"] if isinstance(lb, dict) else lb for lb in issue.get("labels", [])),
                    "state": issue.get("state"),
                }
                if current == {**payload, "labels": sorted(t.labels)}:
                    continue  # sin cambios: no se edita (menos llamadas y menos avisos a las personas)
                self.client.request("PATCH", f"/repos/{self.repo}/issues/{issue['number']}", payload)
                log.append(f"actualizado #{issue['number']} {t.group_id} ({t.kind}, {t.state})")
            elif t.state == "open":
                created = self.client.request(
                    "POST", f"/repos/{self.repo}/issues", {k: v for k, v in payload.items() if k != "state"}
                )
                log.append(f"creado #{created['number']} {t.group_id} ({t.kind})")
        return log
