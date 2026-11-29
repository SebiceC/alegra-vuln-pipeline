"""Notificación a personas (G11): UN resumen por ejecución, no un mensaje por hallazgo.

Va a un tema SNS; AWS Chatbot lo lleva a Slack (formato "custom notification") y el correo es
respaldo. Reglas del mensaje:
- solo campos estructurados (conteos, IDs de grupo, decisiones): NUNCA texto del escáner, que no es
  confiable y podría inyectar contenido en Slack (OWASP LLM05);
- un mensaje por lote o por barrido: avisar de todo, uno por uno, es ruido (P1 del reto);
- el detalle vive en los issues (el board); el mensaje enlaza ahí.
"""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any

from vulnpipe.models import GroupState
from vulnpipe.risk import risk_of

_ORDER = ["act", "attend", "track*", "track"]


def digest(
    states: list[GroupState],
    *,
    now: datetime,
    title: str,
    facts: dict[str, Any] | None = None,
    board_url: str | None = None,
) -> dict[str, Any]:
    """Arma el mensaje en el formato de notificación personalizada de AWS Chatbot."""
    open_states = [s for s in states if s.is_open]
    by_decision = {d: sum(1 for s in open_states if s.ssvc_decision.value == d) for d in _ORDER}
    fix_prs = sorted(s.group_id for s in open_states if s.fix_pr)
    overdue = sorted(s.group_id for s in open_states if s.due_dates.get("fix") and s.due_dates["fix"] < now)
    needs_human = sorted(s.group_id for s in open_states if s.needs_human)
    manipulation = sorted(s.group_id for s in open_states if s.manipulation_suspected)
    forensic = sorted(s.group_id for s in open_states if s.forensic_triage_required)

    lines = [
        "*Abiertos por riesgo:* " + " · ".join(f"{risk_of(d).capitalize()} {n}" for d, n in by_decision.items()),
        f"*Requieren una persona:* {len(needs_human)}" + (f" ({', '.join(needs_human[:8])})" if needs_human else ""),
    ]
    if fix_prs:
        lines.append(f":white_check_mark: *PR de corrección listos para revisar:* {', '.join(fix_prs[:8])}")
    if overdue:
        lines.append(f":warning: *Vencidos:* {len(overdue)} ({', '.join(overdue[:8])})")
    if forensic:
        lines.append(f":rotating_light: *Triage forense:* {', '.join(forensic[:8])}")
    if manipulation:
        lines.append(f":no_entry: *Sospecha de manipulación del escáner:* {', '.join(manipulation[:8])}")
    for key, value in (facts or {}).items():
        lines.append(f"*{key}:* {value}")
    if board_url:
        lines.append(f"<{board_url}|Ver el board de casos>")

    urgent = bool(overdue or forensic or by_decision["act"])
    return {
        "version": "1.0",
        "source": "custom",
        "id": f"vulnpipe-{now:%Y%m%dT%H%M%S}",
        "content": {
            "textType": "client-markdown",
            "title": (":red_circle: " if urgent else ":large_blue_circle: ") + title,
            "description": "\n".join(lines),
        },
        "metadata": {
            "summary": title,
            "eventType": "vulnpipe-digest",
            "relatedResources": [],
            "additionalContext": {"open": str(len(open_states)), "overdue": str(len(overdue))},
        },
    }


def publish(sns: Any, topic_arn: str, message: dict[str, Any]) -> str:
    response = sns.publish(TopicArn=topic_arn, Message=json.dumps(message, ensure_ascii=False))
    return response.get("MessageId", "")
