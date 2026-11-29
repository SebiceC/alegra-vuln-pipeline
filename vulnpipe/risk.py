"""Riesgo contextual (Critical / High / Medium / Low): la escala que usan los equipos.

El cálculo NO cambia: lo decide CISA SSVC (contexto: explotación, automatizable, impacto,
misión). Esta es solo la etiqueta que se muestra. Se distingue siempre de la SEVERIDAD CVSS,
que mide el fallo en abstracto: vuln-002 tiene CVSS crítico pero riesgo bajo (no está en
producción); vuln-008 tiene CVSS medio pero riesgo crítico (se está explotando).
"""

from __future__ import annotations

# Decisión SSVC → riesgo contextual. Los plazos y la autonomía siguen la decisión SSVC.
RISK = {"act": "critical", "attend": "high", "track*": "medium", "track": "low"}
RISK_EMOJI = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🟢"}
RISK_ACTION = {
    "critical": "actuar ya",
    "high": "atender pronto",
    "medium": "seguimiento cercano",
    "low": "ciclo normal",
}


def risk_of(ssvc_decision: str) -> str:
    return RISK.get(ssvc_decision, "low")


def cvss_severity(score: float | None) -> str | None:
    """Severidad cualitativa del CVSS base (FIRST): solo como contexto, nunca decide."""
    if score is None:
        return None
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low" if score > 0 else "none"
