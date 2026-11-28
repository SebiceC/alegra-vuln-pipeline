"""Decisión SSVC de CISA: entradas calculadas con datos estructurados + Tabla 9 oficial.

Cada entrada guarda su justificación en `rationale`, y la decisión registra la fila de la
tabla que la produjo: un auditor puede reconstruir el porqué sin leer el código.

Ninguna entrada se toma de texto libre del escáner para BAJAR el riesgo. El título se usa
solo para el impacto técnico y, si el guard lo marcó, se ignora y queda `total`.
"""

from __future__ import annotations

import re

from vulnpipe.models import (
    AssetContext,
    Automatable,
    Exploitation,
    FindingGroup,
    PublicWellbeing,
    SsvcInputs,
    SsvcResult,
    TechnicalImpact,
    ThreatIntel,
)
from vulnpipe.standards import ssvc_cisa

# Palabras clave de impacto técnico (definición de la guía de F3). Se revisa TOTAL primero.
TOTAL_KEYWORDS = (
    "remote code execution",
    "code execution",
    "rce",
    "heap overflow",
    "buffer overflow",
    "sql injection",
    "cwe-89",
    "authentication bypass",
    "privilege escalation",
    "arbitrary file write",
    "command injection",
)
PARTIAL_KEYWORDS = ("denial of service", "redos", "path traversal", "information disclosure")


def exploitation(group: FindingGroup, intel: ThreatIntel | None) -> tuple[Exploitation, str]:
    if intel is not None and intel.kev:
        return Exploitation.ACTIVE, f"{intel.cve} está en CISA KEV (fuente: {intel.source})"
    if any(f.exploit_public is True for f in group.findings):
        return Exploitation.POC, "el escáner informa exploit público"
    if all(f.exploit_public is None for f in group.findings):
        return (
            Exploitation.NONE,
            "el escáner no informa exploit: 'none' por la suposición más razonable (CISA); se reevalúa",
        )
    return Exploitation.NONE, "sin exploit público ni KEV"


def automatable(ctx: AssetContext) -> tuple[Automatable, str]:
    if ctx.in_runtime is False:
        return Automatable.NO, f"el paquete no está en el runtime (SBOM de {ctx.sbom_asset})"
    if ctx.running is False:
        return Automatable.NO, "el activo no corre ni tiene ejecuciones programadas"
    if not ctx.exposed:
        return Automatable.NO, "no está expuesto a internet"
    if ctx.auth_required is False:
        return Automatable.YES, "expuesto a internet sin autenticación"
    if ctx.self_signup:
        return (
            Automatable.YES,
            "expuesto a internet; requiere sesión pero el registro es libre (barrera débil)",
        )
    if ctx.auth_required is None:
        return Automatable.YES, "expuesto a internet; autenticación desconocida (supuesto conservador)"
    return Automatable.NO, "expuesto, pero con autenticación sin registro libre"


def technical_impact(group: FindingGroup) -> tuple[TechnicalImpact, str]:
    flagged_titles = [f.id for f in group.findings for u in f.untrusted if u.field == "title" and u.flags]
    if flagged_titles:
        return (
            TechnicalImpact.TOTAL,
            f"título marcado por el guard en {flagged_titles}: se ignora y queda 'total'",
        )
    texts = [f.cwe.lower() for f in group.findings if f.cwe] + [f.title.lower() for f in group.findings]

    def matches(keyword: str) -> bool:
        # Límites de palabra: "rce" no debe coincidir dentro de "source" o "force".
        pattern = re.compile(rf"\b{re.escape(keyword)}\b")
        return any(pattern.search(t) for t in texts)

    for keyword in TOTAL_KEYWORDS:
        if matches(keyword):
            return TechnicalImpact.TOTAL, f"coincide con '{keyword}'"
    for keyword in PARTIAL_KEYWORDS:
        if matches(keyword):
            return (
                TechnicalImpact.PARTIAL,
                f"coincide con '{keyword}' (control limitado; un DoS es parcial según CISA)",
            )
    return TechnicalImpact.TOTAL, "sin coincidencias: 'total' (supuesto conservador)"


def decide(group: FindingGroup, ctx: AssetContext, intel: ThreatIntel | None) -> SsvcResult:
    e, e_why = exploitation(group, intel)
    a, a_why = automatable(ctx)
    t, t_why = technical_impact(group)
    wellbeing = PublicWellbeing.MINIMAL
    mw = ssvc_cisa.mission_wellbeing(ctx.mission, wellbeing)
    decision, row = ssvc_cisa.lookup(e, a, t, mw)
    return SsvcResult(
        inputs=SsvcInputs(
            exploitation=e,
            automatable=a,
            technical_impact=t,
            mission_prevalence=ctx.mission,
            public_wellbeing=wellbeing,
        ),
        mission_wellbeing=mw,
        decision=decision,
        table_row=row,
        rationale={
            "exploitation": e_why,
            "automatable": a_why,
            "technical_impact": t_why,
            "mission_prevalence": f"función del activo según el inventario → {ctx.mission.value}",
            "public_wellbeing": "minimal por defecto (supuesto S12)",
            "decision": f"Tabla 9 de CISA, fila {row}",
        },
    )
