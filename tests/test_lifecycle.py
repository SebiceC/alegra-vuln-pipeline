"""F3 / G1-G2: estado entre ejecuciones, cierre por re-escaneo y reapertura (semanas 1 → 2 → 3)."""

from datetime import UTC, datetime

import pytest

from vulnpipe.closure import close_by_rescan
from vulnpipe.models import VexStatus
from vulnpipe.state import InvalidTransition, SqliteStore, apply_decisions, transition
from vulnpipe.verify import verify

AT = {
    "sample_vulns.json": datetime(2026, 11, 27, 9, tzinfo=UTC),
    "rescan_semana2.json": datetime(2026, 12, 4, 9, tzinfo=UTC),
    "rescan_semana3.json": datetime(2026, 12, 11, 9, tzinfo=UTC),
}


@pytest.fixture
def run_week(ingest_week, inventory, intel, policy):
    store = SqliteStore()

    def _run(name: str):
        result = ingest_week(name)
        decisions = verify(result, inventory=inventory, intel_provider=intel, policy=policy)
        changes = apply_decisions(decisions, store, at=AT[name])
        changes += close_by_rescan(result, decisions, store, inventory, at=AT[name])
        return decisions, changes

    yield store, _run
    store.close()


def _state_of(store, decisions, finding_id):
    group_id = next(d.group_id for d in decisions if finding_id in d.finding_ids)
    return store.get(group_id)


def test_week1_creates_one_state_per_group(run_week):
    store, run = run_week
    decisions, changes = run("sample_vulns.json")
    assert len(store.all()) == 10
    assert all(c.from_status is None for c in changes)


def test_same_batch_twice_is_idempotent(run_week):
    store, run = run_week
    run("sample_vulns.json")
    _, changes = run("sample_vulns.json")
    assert len(store.all()) == 10
    assert changes == []


def test_week2_closes_fixed_groups_and_tracks_partial_progress(run_week):
    store, run = run_week
    week1, _ = run("sample_vulns.json")
    run("rescan_semana2.json")

    assert _state_of(store, week1, "vuln-001").vex_status is VexStatus.FIXED
    assert _state_of(store, week1, "vuln-001").verified_by.startswith("rescan:")
    assert _state_of(store, week1, "vuln-008").vex_status is VexStatus.FIXED

    openssl = _state_of(store, week1, "vuln-004")
    assert openssl.vex_status is VexStatus.AFFECTED
    assert openssl.assets_fixed == ["billing-api"]
    assert openssl.assets_open == ["company/base-node:20"]
    assert openssl.images_affected == 8

    # Sigue presente en la semana 2: no se toca.
    assert _state_of(store, week1, "vuln-007").vex_status is VexStatus.AFFECTED
    # not_affected no se reabre por ausencia.
    assert _state_of(store, week1, "vuln-002").vex_status is VexStatus.NOT_AFFECTED


def test_manipulation_suspicion_is_sticky(run_week):
    store, run = run_week
    week1, _ = run("sample_vulns.json")
    run("rescan_semana2.json")  # w2-003 llega sin el texto malicioso
    state = _state_of(store, week1, "vuln-003")
    assert state.vex_status is VexStatus.UNDER_INVESTIGATION
    assert state.manipulation_suspected


def test_reconcile_keeps_known_facts(run_week, ingest_week, inventory, intel, policy):
    from vulnpipe.state import reconcile

    store, run = run_week
    week1, _ = run("sample_vulns.json")
    week2 = verify(
        ingest_week("rescan_semana2.json"), inventory=inventory, intel_provider=intel, policy=policy
    )
    effective = {d.group_id: d for d in reconcile(week2, store)}

    vuln_003 = effective[next(d.group_id for d in week1 if "vuln-003" in d.finding_ids)]
    assert vuln_003.manipulation_suspected  # w2-003 llegó limpio, pero la sospecha no se olvida
    assert vuln_003.vex.status is VexStatus.UNDER_INVESTIGATION
    assert vuln_003.autonomy_level.value == "L3"
    assert vuln_003.due_dates["fix"].isoformat() == "2026-11-30T08:00:00+00:00"  # plazo original


def test_week2_new_dev_dependency_is_not_affected(run_week):
    store, run = run_week
    run("sample_vulns.json")
    week2, _ = run("rescan_semana2.json")
    state = _state_of(store, week2, "w2-012")
    assert state.vex_status is VexStatus.NOT_AFFECTED
    assert state.verified_by == "sbom:billing-api"


def test_week3_reopens_regression_and_respects_scope(run_week):
    store, run = run_week
    week1, _ = run("sample_vulns.json")
    run("rescan_semana2.json")
    _, changes = run("rescan_semana3.json")

    regression = _state_of(store, week1, "vuln-001")
    assert regression.vex_status is VexStatus.AFFECTED
    assert regression.reopen_count == 1
    assert any(c.reason.startswith("reaparece") for c in changes)

    # invoice-pdf-generator no estaba en el alcance de la semana 3: nada cambia.
    assert _state_of(store, week1, "vuln-003").vex_status is VexStatus.UNDER_INVESTIGATION
    assert _state_of(store, week1, "vuln-011").vex_status is VexStatus.UNDER_INVESTIGATION
    assert _state_of(store, week1, "vuln-004").assets_open == ["company/base-node:20"]


def test_deadline_clock_never_restarts(run_week):
    store, run = run_week
    week1, _ = run("sample_vulns.json")
    before = _state_of(store, week1, "vuln-007").due_dates["fix"]
    run("rescan_semana2.json")
    assert _state_of(store, week1, "vuln-007").due_dates["fix"] == before


def test_forbidden_transitions(run_week):
    store, run = run_week
    week1, _ = run("sample_vulns.json")
    state = _state_of(store, week1, "vuln-001")
    at = datetime(2026, 11, 28, tzinfo=UTC)
    with pytest.raises(InvalidTransition):
        transition(state, VexStatus.FIXED, actor="pipeline", reason="x", at=at)
    with pytest.raises(InvalidTransition):
        transition(state, VexStatus.FIXED, actor="human:sebastian", reason="x", at=at)
    with pytest.raises(InvalidTransition):
        transition(state, VexStatus.FIXED, actor="ai", reason="x", at=at)
    assert (
        transition(state, VexStatus.FIXED, actor="closure", reason="x", at=at).vex_status is VexStatus.FIXED
    )


def test_sqlite_store_persists_to_disk(tmp_path, ingest_week, inventory, intel, policy):
    path = tmp_path / "state.db"
    decisions = verify(
        ingest_week("sample_vulns.json"), inventory=inventory, intel_provider=intel, policy=policy
    )
    store = SqliteStore(path)
    apply_decisions(decisions, store, at=AT["sample_vulns.json"])
    store.close()
    reopened = SqliteStore(path)
    assert len(reopened.all()) == 10
    reopened.close()
