"""La transcripción de las Tablas 8 y 9 de CISA SSVC es completa y fiel."""

from collections import Counter
from itertools import product

from vulnpipe.models import (
    Automatable,
    Exploitation,
    MissionPrevalence,
    MissionWellbeing,
    PublicWellbeing,
    SsvcDecision,
    TechnicalImpact,
)
from vulnpipe.standards import ssvc_cisa


def test_table_9_covers_all_36_combinations_once():
    combos = set(product(Exploitation, Automatable, TechnicalImpact, MissionWellbeing))
    assert set(ssvc_cisa.TABLE_9) == combos
    assert sorted(row for _, row in ssvc_cisa.TABLE_9.values()) == list(range(1, 37))


def test_table_9_decision_counts_match_the_guide():
    # Conteo por decisión en la Tabla 9 de la guía de CISA (nov-2022).
    counts = Counter(decision for decision, _ in ssvc_cisa.TABLE_9.values())
    # Track: 1-5, 7, 8, 10, 11, 13, 14, 16, 19, 20, 22, 25, 26, 28 · Track*: 6, 15, 17, 23
    # Attend: 9, 12, 18, 21, 24, 27, 29, 31, 32, 34 · Act: 30, 33, 35, 36
    assert counts == {
        SsvcDecision.TRACK: 18,
        SsvcDecision.TRACK_STAR: 4,
        SsvcDecision.ATTEND: 10,
        SsvcDecision.ACT: 4,
    }
    by_decision = {d: sorted(r for dec, r in ssvc_cisa.TABLE_9.values() if dec is d) for d in SsvcDecision}
    assert by_decision[SsvcDecision.TRACK_STAR] == [6, 15, 17, 23]
    assert by_decision[SsvcDecision.ACT] == [30, 33, 35, 36]


def test_table_9_rows_used_by_the_challenge():
    e, a, t, mw = Exploitation, Automatable, TechnicalImpact, MissionWellbeing
    assert ssvc_cisa.lookup(e.POC, a.YES, t.TOTAL, mw.HIGH) == (SsvcDecision.ATTEND, 24)  # vuln-001, 003
    assert ssvc_cisa.lookup(e.NONE, a.NO, t.PARTIAL, mw.MEDIUM) == (SsvcDecision.TRACK, 2)  # vuln-002
    assert ssvc_cisa.lookup(e.NONE, a.YES, t.PARTIAL, mw.HIGH) == (SsvcDecision.ATTEND, 9)  # vuln-004/005
    assert ssvc_cisa.lookup(e.NONE, a.NO, t.TOTAL, mw.LOW) == (SsvcDecision.TRACK, 4)  # vuln-006
    assert ssvc_cisa.lookup(e.ACTIVE, a.YES, t.TOTAL, mw.HIGH) == (SsvcDecision.ACT, 36)  # vuln-008
    assert ssvc_cisa.lookup(e.ACTIVE, a.NO, t.PARTIAL, mw.LOW) == (SsvcDecision.TRACK, 25)  # tope KEV


def test_table_8_essential_is_always_high_and_minimal_minimal_is_low():
    for wellbeing in PublicWellbeing:
        assert ssvc_cisa.mission_wellbeing(MissionPrevalence.ESSENTIAL, wellbeing) is MissionWellbeing.HIGH
    assert (
        ssvc_cisa.mission_wellbeing(MissionPrevalence.MINIMAL, PublicWellbeing.MINIMAL)
        is MissionWellbeing.LOW
    )
    assert (
        ssvc_cisa.mission_wellbeing(MissionPrevalence.SUPPORT, PublicWellbeing.MINIMAL)
        is MissionWellbeing.MEDIUM
    )
    assert len(ssvc_cisa.TABLE_8) == 9
