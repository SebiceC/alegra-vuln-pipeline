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
    labels = ["vulnpipe", f"ssvc:{state.ssvc_decision.value}", f"owner:{state.owner}"]
    if state.lane:
        labels.append(f"lane:{state.lane.value}")
    if state.needs_human:
        labels.append("needs-human")
    if kind == "incident":
        labels.append("incident")
    return labels


def _body(state: GroupState, kind: str) -> str:
    d = state.last_decision
    vex = d.get("vex") or {}
    ssvc = d.get("ssvc", {})
    inputs = state.ssvc_inputs.model_dump(mode="json") if state.ssvc_inputs else ssvc.get("inputs", {})
    due = state.due_dates.get("fix")
    lines = [
        f"<!-- vulnpipe:fingerprint={state.fingerprint} kind={kind} -->",
        f"**Grupo** `{state.group_id}` · hallazgos: {', '.join(md_escape(x) for x in state.finding_ids)}",
        "",
        "| Campo | Valor |",
        "|---|---|",
        f"| SSVC | {state.ssvc_decision.value} (fila {state.ssvc_row}) |",
        f"| Entradas | E={inputs.get('exploitation')} · A={inputs.get('automatable')} · "
        f"TI={inputs.get('technical_impact')} · MP={inputs.get('mission_prevalence')} |",
        f"| KEV / EPSS | {'sí' if state.kev else 'no'} / {state.epss if state.epss is not None else '-'} |",
        f"| Vence | {due.isoformat() if due else '-'} |",
        f"| Estado VEX | {state.vex_status.value} |",
        f"| Autonomía | {state.autonomy_level.value} |",
        f"| Dueño | {state.owner} |",
        f"| Título del escáner | {md_escape(d.get('title'))} |",
        "",
        f"**Acción:** {md_escape(vex.get('action_statement') or vex.get('impact_statement'))}",
    ]
    if d.get("mitigation"):
        lines.append(f"**Mitigación mientras no hay parche:** {md_escape(d['mitigation'])}")
    ai = state.ai_analysis
    if ai:
        lines += ["", "**Análisis de IA (verificado por código; sugiere, no decide):**"]
        if "summary" in ai:
            lines.append(f"- Resumen: {md_escape(ai['summary']['output'].get('summary_es'))}")
        if "reachability" in ai:
            r = ai["reachability"]["output"]
            cites = ", ".join(f"`{md_escape(e['file'])}:{e['line']}`" for e in r.get("evidence", []))
            lines.append(f"- Reachability: {'alcanzable' if r.get('reachable') else 'no alcanzable'} {cites}")
        if "contrast" in ai:
            for c in ai["contrast"]["output"].get("contradictions", []):
                lines.append(f"- Contradicción entre fuentes: {md_escape(c)}")
        if "remediation" in ai:
            draft = ai["remediation"]["output"]
            risk = draft.get("breaking_change_risk")
            lines.append(f"- Borrador de PR: {md_escape(draft.get('pr_title'))} (riesgo de cambio: {risk})")
        first = next(iter(ai.values()))
        lines.append(f"- Modelo: {md_escape(first.get('model_id'))} · prompt {first.get('prompt_version')}")
    reasons = [r for r in state.human_required_reasons if r in REASON_TEXT]
    if reasons:
        lines += ["", "**Requiere una persona:**", *[f"- [ ] {REASON_TEXT[r]}" for r in reasons]]
    if kind == "incident":
        lines += [
            "",
            "**Triage forense (CISA BOD 26-04, guía de implementación):**",
            "- [ ] Acotar el alcance (activos, ventana de exposición)",
            "- [ ] Preservar evidencia antes de parchear",
            "- [ ] Contener si hay indicios",
            "- [ ] Analizar: explotación, persistencia, movimiento lateral, exfiltración",
            "- [ ] Concluir: sin indicios (firma humana) o escalar a incidente",
        ]
    lines += ["", "_Generado por vulnpipe. El texto del escáner se muestra escapado (OWASP LLM05)._"]
    return "\n".join(lines)


def build_tickets(states: list[GroupState]) -> list[Ticket]:
    tickets: list[Ticket] = []
    for state in sorted(states, key=lambda s: (-s.ssvc_decision.rank, s.group_id)):
        status = "open" if state.is_open else "closed"
        subject = state.cve or state.last_decision.get("cwe") or "hallazgo"
        root = state.last_decision.get("root_cause") or "-"
        title = f"[{state.ssvc_decision.value.upper()}] {subject} en {root}"
        if state.package_name:
            title += f" ({state.package_name})"
        kinds = ["remediation"] + (["incident"] if state.forensic_triage_required else [])
        for kind in kinds:
            tickets.append(
                Ticket(
                    fingerprint=state.fingerprint,
                    group_id=state.group_id,
                    kind=kind,
                    title=(("[INCIDENTE] " if kind == "incident" else "") + md_escape(title))[:250],
                    body=_body(state, kind),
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
