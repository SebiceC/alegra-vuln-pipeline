"""F3: reglas de cada módulo de verificación, probadas una por una."""

import json
from datetime import UTC, date, datetime

import pytest

from vulnpipe.cli import main
from vulnpipe.context import resolve_context
from vulnpipe.cvss_bte import estimate
from vulnpipe.dedupe import group_findings
from vulnpipe.ingest import ingest_file
from vulnpipe.models import (
    AutonomyLevel,
    MissionPrevalence,
    SsvcDecision,
    TechnicalImpact,
    ThreatIntel,
    VexStatus,
)
from vulnpipe.route import autonomy, clock_start
from vulnpipe.ssvc import technical_impact
from vulnpipe.vex import initial_vex


@pytest.fixture
def groups(week1, inventory):
    return {tuple(g.finding_ids): g for g in group_findings(week1.findings, inventory)}


class TestDedupe:
    def test_openssl_findings_are_one_group(self, groups):
        group = groups[("vuln-004", "vuln-005")]
        assert group.root_cause == "company/base-node:20"
        assert group.fixed_version == "3.0.17-1"
        assert group.inherited == {"fixed_version": "vuln-004"}

    def test_group_id_is_stable_across_runs(self, week1, inventory):
        first = [g.group_id for g in group_findings(week1.findings, inventory)]
        second = [g.group_id for g in group_findings(week1.findings, inventory)]
        assert first == second

    def test_asff_openssl_joins_the_same_group(self, data_dir, policy, patterns, inventory, week1):
        asff = ingest_file(data_dir / "asff/inspector_findings.json", policy=policy, patterns=patterns)
        merged = group_findings(week1.findings + asff.findings, inventory)
        openssl = next(g for g in merged if "vuln-004" in g.finding_ids)
        assert len(openssl.findings) == 3  # vuln-004, vuln-005 y el hallazgo de Inspector

    def test_conflicting_versions_are_not_merged(self, week1, inventory):
        a = next(f for f in week1.findings if f.id == "vuln-004")
        b = a.model_copy(update={"id": "x", "package": a.package.model_copy(update={"fixed_version": "9.9"})})
        group = group_findings([a, b], inventory)[0]
        assert "fixed_version" in group.conflicts
        assert group.fixed_version is None


class TestContext:
    def test_inventory_owner_and_exposure_for_base_image(self, groups, inventory, policy):
        ctx = resolve_context(groups[("vuln-004", "vuln-005")], inventory, policy)
        assert (ctx.owner, ctx.owner_source) == ("platform", "inventory")
        assert ctx.exposed and ctx.mission is MissionPrevalence.ESSENTIAL

    def test_sbom_proves_absence(self, groups, inventory, policy):
        ctx = resolve_context(groups[("vuln-002",)], inventory, policy)
        assert ctx.in_runtime is False and ctx.sbom_asset == "reports-service"

    def test_unused_image_is_minimal(self, groups, inventory, policy):
        ctx = resolve_context(groups[("vuln-006",)], inventory, policy)
        assert ctx.running is False and ctx.mission is MissionPrevalence.MINIMAL

    def test_asset_outside_inventory(self, groups, inventory, policy):
        ctx = resolve_context(groups[("vuln-010",)], inventory, policy)
        assert (ctx.owner, ctx.owner_source) == ("security", "default")
        assert ctx.exposed and ctx.mission is MissionPrevalence.SUPPORT
        assert len(ctx.warnings) == 3


class TestSsvcInputs:
    def test_flagged_title_cannot_lower_impact(self, groups):
        group = groups[("vuln-004", "vuln-005")]
        finding = group.findings[0]
        tricked = finding.model_copy(
            update={
                "untrusted": [
                    u.model_copy(update={"flags": ["decision_override_attempt"]}) for u in finding.untrusted
                ]
            }
        )
        impact, why = technical_impact(group.model_copy(update={"findings": [tricked]}))
        assert impact is TechnicalImpact.TOTAL and "guard" in why

    def test_keywords_use_word_boundaries(self, groups):
        group = groups[("vuln-001",)]
        fake = group.findings[0].model_copy(update={"title": "Resource exhaustion in source maps"})
        impact, why = technical_impact(group.model_copy(update={"findings": [fake]}))
        assert (
            impact is TechnicalImpact.TOTAL and "conservador" in why
        )  # 'rce' no coincide dentro de 'source'


class TestVexAndRoute:
    def test_manipulation_wins_over_sbom(self, groups, inventory, policy):
        group = groups[("vuln-003",)]
        ctx = resolve_context(group, inventory, policy).model_copy(update={"in_runtime": False})
        assert initial_vex(group, ctx).status is VexStatus.UNDER_INVESTIGATION

    def test_kev_date_starts_the_clock(self):
        batch = datetime(2026, 11, 27, 8, tzinfo=UTC)
        intel = ThreatIntel(cve="CVE-X", kev=True, epss=0.5, kev_date_added=date(2026, 11, 20))
        assert clock_start(batch, intel) == datetime(2026, 11, 20, tzinfo=UTC)
        assert clock_start(batch, None) == batch

    @pytest.mark.parametrize(
        "reason", ["manipulation_suspected", "forensic_triage", "retire_or_accept_risk", "fleet_reboot"]
    )
    def test_l3_conditions_override_ssvc(self, reason):
        assert autonomy(SsvcDecision.TRACK, [reason]) is AutonomyLevel.L3

    def test_informative_reasons_do_not_raise_level(self):
        assert autonomy(SsvcDecision.TRACK, ["no_owner_in_inventory", "no_fix_available"]) is AutonomyLevel.L1


def test_cvss_bte_explains_why_9_1_means_little():
    bte = estimate(9.1, kev=False, exploit_public=False, exposed=False, in_runtime=False, running=True,
                   mission=MissionPrevalence.SUPPORT)  # fmt: skip
    assert bte.band.value == "medium"  # crítica → baja una por E:U y otra por MAV:L
    assert bte.exploit_maturity == "U" and bte.mav == "L"


def test_cli_triage_week1(data_dir, capsys):
    assert main(["triage", str(data_dir / "sample_vulns.json")]) == 0
    out = capsys.readouterr().out
    first_row = out.splitlines()[2]
    assert (
        "vuln-008" in first_row and "ACT" in first_row and "VENCIDO" in first_row and "forense" in first_row
    )
    assert out.count("CAMBIO") == 10


def test_cli_triage_accumulates_state(data_dir, tmp_path, capsys):
    state = tmp_path / "state.db"
    for week in ("sample_vulns.json", "rescan_semana2.json", "rescan_semana3.json"):
        assert main(["triage", str(data_dir / week), "--state", str(state)]) == 0
    out = capsys.readouterr().out
    assert "affected → fixed" in out
    assert "reaparece tras el cierre" in out
    assert json.loads(json.dumps(out.count("estado:"))) == 3
