"""Reporte en markdown: la tabla del entregable ③ más el estado del ciclo de vida.

Se genera desde el estado acumulado y el ledger, así que siempre coincide con la evidencia.
"""

from __future__ import annotations

from datetime import datetime

from vulnpipe.metrics import Metrics
from vulnpipe.models import GroupState
from vulnpipe.tickets import md_escape

_DECISION_LABEL = {"act": "**Critical** (Act)", "attend": "**High** (Attend)", "track*": "Medium (Track\\*)",
                   "track": "Low (Track)"}  # fmt: skip


def _row(s: GroupState, now: datetime) -> str:
    d = s.last_decision
    # Entradas del ESTADO: incluyen reevaluaciones del barrido (p. ej. un CVE que entró a KEV).
    inputs = s.ssvc_inputs.model_dump(mode="json") if s.ssvc_inputs else (d.get("ssvc") or {}).get("inputs") or {}
    bte = d.get("cvss_bte") or {}
    due = s.due_dates.get("fix")
    overdue = " ⚠️ vencido" if (s.is_open and due and due < now) else ""
    marks = []
    if s.manipulation_suspected:
        marks.append("manipulación")
    if s.forensic_triage_required:
        marks.append("forense")
    if s.reopen_count:
        marks.append(f"reabierto ×{s.reopen_count}")
    vex = s.vex_status.value
    if s.vex_justification and vex == "not_affected":
        vex += f" ({s.vex_justification.value})"
    action = (d.get("vex") or {}).get("action_statement") or (d.get("vex") or {}).get("impact_statement") or ""
    if s.accepted_until:
        action = f"Riesgo aceptado hasta {s.accepted_until} por {s.accepted_by}"
    return (
        f"| `{s.group_id}` | {', '.join(s.finding_ids)} | "
        f"{bte.get('base', '-')} → {bte.get('band', '-')} | "
        f"{'KEV' if s.kev else 'no'} / {s.epss if s.epss is not None else '-'} | "
        f"{inputs.get('exploitation')}/{inputs.get('automatable')}/{inputs.get('technical_impact')}/"
        f"{inputs.get('mission_prevalence')} → {_DECISION_LABEL.get(s.ssvc_decision.value)} (fila {s.ssvc_row}) | "
        f"{due:%Y-%m-%d}{overdue} | {vex} | {s.autonomy_level.value} | {md_escape(action)} | {s.owner} | "
        f"{', '.join(marks)} |"
    )


def render(states: list[GroupState], metrics: Metrics, *, now: datetime, title: str) -> str:
    ordered = sorted(states, key=lambda s: (not s.is_open, -s.ssvc_decision.rank, -(s.epss or -1), s.group_id))
    lines = [
        f"# {title}",
        "",
        f"Generado: {now.isoformat()} · grupos: {metrics.groups} · hallazgos recibidos: {metrics.findings_received}",
        "",
        "> KEV y EPSS son datos **mock** (CVE ficticios). CVSS-BTE es una banda estimada, informativa: "
        "la decisión la toma CISA SSVC.",
        "",
        "## Resumen",
        "",
        f"- Por estado: {', '.join(f'{k}: {v}' for k, v in sorted(metrics.by_status.items()))}",
        f"- Abiertos por SSVC: {', '.join(f'{k}: {v}' for k, v in sorted(metrics.open_by_ssvc.items())) or '-'}",
        f"- Abiertos vencidos: {metrics.open_overdue}",
        f"- No requieren intervención humana: {metrics.no_human_needed} de {metrics.groups} "
        f"({metrics.pct_no_human_needed:.0%}); requieren persona: {metrics.needing_human}",
        f"- Ruido eliminado por consolidación: {metrics.noise_reduction:.0%}",
        "",
        "## Decisiones",
        "",
        "| Grupo | Hallazgos | CVSS → BTE | KEV / EPSS | Riesgo por SSVC (E/A/TI/misión → riesgo) | Vence | VEX | "
        "Autonomía | Acción | Dueño | Marcas |",
        "|---|---|---|---|---|---|---|---|---|---|---|",
        *[_row(s, now) for s in ordered],
        "",
        "## Por qué interviene una persona",
        "",
    ]
    for s in ordered:
        if s.needs_human and s.is_open:
            lines.append(f"- `{s.group_id}` ({', '.join(s.finding_ids)}): {', '.join(s.human_required_reasons)}")
    lines += [
        "",
        "## Métricas",
        "",
        f"- Tiempo de procesamiento por hallazgo: {metrics.avg_processing_ms_per_finding} ms "
        f"(línea base manual supuesta: {metrics.manual_minutes_baseline} min; ahorro estimado: "
        f"{metrics.estimated_hours_saved} h)",
        f"- Tiempo hasta la corrección (h, promedio por SSVC): {metrics.time_to_fix_hours or '-'}",
        f"- Reaperturas: {metrics.reopened} · reglas aprendidas aplicadas: {metrics.rules_applied}",
        f"- Entradas en el ledger: {metrics.ledger_entries} (verificar con `vulnpipe verify-ledger`)",
        "",
    ]
    return "\n".join(lines)
