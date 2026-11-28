"""CVSS v4.0 BTE estimado: el puntaje base ajustado por amenaza (Threat) y entorno (Environmental).

Es INFORMATIVO. El JSON del reto trae un número sin vector ni versión (supuesto S2), así
que no se puede calcular el puntaje oficial: se estima una banda para mostrar por qué un
9.1 puede no significar nada en su contexto (vuln-002). La decisión la toma SSVC.
"""

from __future__ import annotations

from vulnpipe.models import CvssBand, CvssBte, MissionPrevalence

_BANDS = [CvssBand.LOW, CvssBand.MEDIUM, CvssBand.HIGH, CvssBand.CRITICAL]


def base_band(score: float | None) -> CvssBand:
    if score is None:
        return CvssBand.HIGH  # sin CVSS (p. ej. SAST): conservador
    if score >= 9.0:
        return CvssBand.CRITICAL
    if score >= 7.0:
        return CvssBand.HIGH
    if score >= 4.0:
        return CvssBand.MEDIUM
    return CvssBand.LOW


def estimate(
    cvss_base: float | None,
    *,
    kev: bool,
    exploit_public: bool | None,
    exposed: bool,
    in_runtime: bool | None,
    running: bool | None,
    mission: MissionPrevalence,
) -> CvssBte:
    index = _BANDS.index(base_band(cvss_base))
    rationale = [f"base {cvss_base if cvss_base is not None else 'sin CVSS'} → {_BANDS[index].value}"]

    # Threat: Exploit Maturity.
    if kev:
        maturity, delta = "A", +1
        rationale.append("E:A (en CISA KEV) → sube una banda")
    elif exploit_public:
        maturity, delta = "P", 0
        rationale.append("E:P (exploit público) → sin cambio")
    else:
        maturity, delta = "U", -1
        rationale.append("E:U (sin exploit conocido) → baja una banda")
    index += delta

    # Environmental: vector de ataque modificado.
    if exposed:
        mav = "N"
        rationale.append("MAV:N (expuesto a internet)")
    elif in_runtime is False or running is False:
        mav = "L"
        index -= 1
        rationale.append("MAV:L (no está en el runtime o no corre) → baja una banda")
    else:
        mav = "A"
        rationale.append("MAV:A (red interna)")

    # Environmental: requisitos de seguridad del activo (CR/IR/AR).
    requirements = {MissionPrevalence.ESSENTIAL: "H", MissionPrevalence.SUPPORT: "M"}.get(mission, "L")
    if requirements == "H":
        index += 1
        rationale.append("CR/IR/AR:H (función esencial) → sube una banda")

    index = max(0, min(index, len(_BANDS) - 1))
    return CvssBte(
        base=cvss_base,
        exploit_maturity=maturity,
        mav=mav,
        security_requirements=requirements,
        band=_BANDS[index],
        rationale=rationale,
    )
