"""Exportación OpenVEX 0.2.0: el registro de decisiones legible por máquina.

Escáneres como Trivy y Grype consumen este documento para no volver a reportar lo que ya
se verificó como `not_affected`. Se genera desde el ESTADO (lo acumulado), no desde un lote.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from vulnpipe.models import GroupState, VexStatus

OPENVEX_CONTEXT = "https://openvex.dev/ns/v0.2.0"
AUTHOR = "vulnpipe · Alegra Cloud Security"


def _vulnerability(state: GroupState) -> dict[str, Any]:
    decision = state.last_decision
    if state.cve:
        return {"name": state.cve}
    # SAST sin CVE: CWE + grupo, para que la identidad sea estable.
    return {"name": f"{decision.get('cwe') or 'SAST'}:{state.group_id}", "description": decision.get("title")}


def _action(state: GroupState) -> str:
    if state.accepted_until:
        return (
            f"Riesgo aceptado por {state.accepted_by} hasta {state.accepted_until.isoformat()}: "
            f"{state.acceptance_reason}"
        )
    if state.retire_requested_by:
        return f"Retiro del activo aprobado por {state.retire_requested_by}; pendiente de confirmación en inventario"
    return state.last_decision.get("vex", {}).get("action_statement") or "Corregir según el ticket del grupo"


def statement(state: GroupState) -> dict[str, Any]:
    products = sorted({*state.assets_open, *state.assets_fixed}) or [state.last_decision.get("root_cause")]
    out: dict[str, Any] = {
        "vulnerability": _vulnerability(state),
        "products": [{"@id": p} for p in products if p],
        "status": state.vex_status.value,
        "timestamp": state.last_seen.isoformat(),
    }
    if state.vex_status is VexStatus.NOT_AFFECTED:
        out["justification"] = state.vex_justification.value if state.vex_justification else None
        out["impact_statement"] = f"Verificado por {state.verified_by}"
    elif state.vex_status is VexStatus.AFFECTED:
        out["action_statement"] = _action(state)
    elif state.vex_status is VexStatus.UNDER_INVESTIGATION:
        out["impact_statement"] = state.last_decision.get("vex", {}).get("impact_statement") or "En investigación"
    elif state.vex_status is VexStatus.FIXED:
        out["impact_statement"] = f"Corregido; evidencia: {state.verified_by}"
    return out


def build_document(states: list[GroupState], *, now: datetime, document_id: str) -> dict[str, Any]:
    return {
        "@context": OPENVEX_CONTEXT,
        "@id": document_id,
        "author": AUTHOR,
        "role": "Document Creator",
        "timestamp": now.isoformat(),
        "version": 1,
        "statements": [statement(s) for s in sorted(states, key=lambda s: s.group_id)],
    }
