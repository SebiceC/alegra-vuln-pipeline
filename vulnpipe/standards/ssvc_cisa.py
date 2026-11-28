"""CISA SSVC: Tablas 8 y 9 de la guía oficial, transcritas como datos.

Fuente: CISA Stakeholder-Specific Vulnerability Categorization Guide, noviembre de 2022
(https://www.cisa.gov/sites/default/files/publications/cisa-ssvc-guide%20508c.pdf).

Es un estándar externo: NO va en config/policy.yaml y no se ajusta. Codificarlo como datos
(y no como `if` anidados) permite comprobar fila por fila contra el documento y registrar en
la evidencia qué fila produjo cada decisión.
"""

from __future__ import annotations

from vulnpipe.models import (
    Automatable,
    Exploitation,
    MissionPrevalence,
    MissionWellbeing,
    PublicWellbeing,
    SsvcDecision,
    TechnicalImpact,
)

_MP = MissionPrevalence
_PW = PublicWellbeing
_MW = MissionWellbeing

# Tabla 8: Mission Prevalence × Public Well-Being Impact → Mission and Well-Being.
TABLE_8: dict[tuple[MissionPrevalence, PublicWellbeing], MissionWellbeing] = {
    (_MP.MINIMAL, _PW.MINIMAL): _MW.LOW,
    (_MP.MINIMAL, _PW.MATERIAL): _MW.MEDIUM,
    (_MP.MINIMAL, _PW.IRREVERSIBLE): _MW.HIGH,
    (_MP.SUPPORT, _PW.MINIMAL): _MW.MEDIUM,
    (_MP.SUPPORT, _PW.MATERIAL): _MW.MEDIUM,
    (_MP.SUPPORT, _PW.IRREVERSIBLE): _MW.HIGH,
    (_MP.ESSENTIAL, _PW.MINIMAL): _MW.HIGH,
    (_MP.ESSENTIAL, _PW.MATERIAL): _MW.HIGH,
    (_MP.ESSENTIAL, _PW.IRREVERSIBLE): _MW.HIGH,
}

_E = Exploitation
_A = Automatable
_T = TechnicalImpact
_D = SsvcDecision

# Tabla 9: (fila, Exploitation, Automatable, Technical Impact, Mission and Well-Being, decisión).
_ROWS: tuple[tuple[int, Exploitation, Automatable, TechnicalImpact, MissionWellbeing, SsvcDecision], ...] = (
    (1, _E.NONE, _A.NO, _T.PARTIAL, _MW.LOW, _D.TRACK),
    (2, _E.NONE, _A.NO, _T.PARTIAL, _MW.MEDIUM, _D.TRACK),
    (3, _E.NONE, _A.NO, _T.PARTIAL, _MW.HIGH, _D.TRACK),
    (4, _E.NONE, _A.NO, _T.TOTAL, _MW.LOW, _D.TRACK),
    (5, _E.NONE, _A.NO, _T.TOTAL, _MW.MEDIUM, _D.TRACK),
    (6, _E.NONE, _A.NO, _T.TOTAL, _MW.HIGH, _D.TRACK_STAR),
    (7, _E.NONE, _A.YES, _T.PARTIAL, _MW.LOW, _D.TRACK),
    (8, _E.NONE, _A.YES, _T.PARTIAL, _MW.MEDIUM, _D.TRACK),
    (9, _E.NONE, _A.YES, _T.PARTIAL, _MW.HIGH, _D.ATTEND),
    (10, _E.NONE, _A.YES, _T.TOTAL, _MW.LOW, _D.TRACK),
    (11, _E.NONE, _A.YES, _T.TOTAL, _MW.MEDIUM, _D.TRACK),
    (12, _E.NONE, _A.YES, _T.TOTAL, _MW.HIGH, _D.ATTEND),
    (13, _E.POC, _A.NO, _T.PARTIAL, _MW.LOW, _D.TRACK),
    (14, _E.POC, _A.NO, _T.PARTIAL, _MW.MEDIUM, _D.TRACK),
    (15, _E.POC, _A.NO, _T.PARTIAL, _MW.HIGH, _D.TRACK_STAR),
    (16, _E.POC, _A.NO, _T.TOTAL, _MW.LOW, _D.TRACK),
    (17, _E.POC, _A.NO, _T.TOTAL, _MW.MEDIUM, _D.TRACK_STAR),
    (18, _E.POC, _A.NO, _T.TOTAL, _MW.HIGH, _D.ATTEND),
    (19, _E.POC, _A.YES, _T.PARTIAL, _MW.LOW, _D.TRACK),
    (20, _E.POC, _A.YES, _T.PARTIAL, _MW.MEDIUM, _D.TRACK),
    (21, _E.POC, _A.YES, _T.PARTIAL, _MW.HIGH, _D.ATTEND),
    (22, _E.POC, _A.YES, _T.TOTAL, _MW.LOW, _D.TRACK),
    (23, _E.POC, _A.YES, _T.TOTAL, _MW.MEDIUM, _D.TRACK_STAR),
    (24, _E.POC, _A.YES, _T.TOTAL, _MW.HIGH, _D.ATTEND),
    (25, _E.ACTIVE, _A.NO, _T.PARTIAL, _MW.LOW, _D.TRACK),
    (26, _E.ACTIVE, _A.NO, _T.PARTIAL, _MW.MEDIUM, _D.TRACK),
    (27, _E.ACTIVE, _A.NO, _T.PARTIAL, _MW.HIGH, _D.ATTEND),
    (28, _E.ACTIVE, _A.NO, _T.TOTAL, _MW.LOW, _D.TRACK),
    (29, _E.ACTIVE, _A.NO, _T.TOTAL, _MW.MEDIUM, _D.ATTEND),
    (30, _E.ACTIVE, _A.NO, _T.TOTAL, _MW.HIGH, _D.ACT),
    (31, _E.ACTIVE, _A.YES, _T.PARTIAL, _MW.LOW, _D.ATTEND),
    (32, _E.ACTIVE, _A.YES, _T.PARTIAL, _MW.MEDIUM, _D.ATTEND),
    (33, _E.ACTIVE, _A.YES, _T.PARTIAL, _MW.HIGH, _D.ACT),
    (34, _E.ACTIVE, _A.YES, _T.TOTAL, _MW.LOW, _D.ATTEND),
    (35, _E.ACTIVE, _A.YES, _T.TOTAL, _MW.MEDIUM, _D.ACT),
    (36, _E.ACTIVE, _A.YES, _T.TOTAL, _MW.HIGH, _D.ACT),
)

# Índice para consultar: (E, A, TI, MW) → (decisión, fila).
TABLE_9: dict[tuple[Exploitation, Automatable, TechnicalImpact, MissionWellbeing], tuple[SsvcDecision, int]] = {
    (e, a, t, mw): (decision, row) for row, e, a, t, mw, decision in _ROWS
}


def mission_wellbeing(mission: MissionPrevalence, wellbeing: PublicWellbeing) -> MissionWellbeing:
    return TABLE_8[(mission, wellbeing)]


def lookup(
    exploitation: Exploitation,
    automatable: Automatable,
    technical_impact: TechnicalImpact,
    mission_and_wellbeing: MissionWellbeing,
) -> tuple[SsvcDecision, int]:
    """Decisión SSVC y número de fila de la Tabla 9."""
    return TABLE_9[(exploitation, automatable, technical_impact, mission_and_wellbeing)]
