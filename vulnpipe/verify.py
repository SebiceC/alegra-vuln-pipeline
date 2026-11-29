"""Verificación (ISO/IEC 30111): de hallazgos aceptados a una decisión por problema.

consolidar → contexto → KEV/EPSS → CVSS-BTE → SSVC → ruteo (plazo, autonomía) → VEX

No tiene estado: con la misma entrada produce siempre lo mismo. Recordar entre
ejecuciones es trabajo de `state.py`; cerrar por re-escaneo, de `closure.py`.
"""

from __future__ import annotations

from vulnpipe import inventory as inv
from vulnpipe.context import resolve_context
from vulnpipe.cvss_bte import estimate
from vulnpipe.dedupe import group_findings
from vulnpipe.enrich import ThreatIntelProvider
from vulnpipe.ingest import IngestResult
from vulnpipe.models import Decision, FindingGroup, Inventory
from vulnpipe.policy import Policy
from vulnpipe.route import (
    autonomy,
    clock_start,
    deadline_and_flags,
    due_dates,
    human_reasons,
    mitigation_for,
    reassessment_triggers,
)
from vulnpipe.ssvc import decide
from vulnpipe.vex import initial_vex


def decide_group(
    group: FindingGroup,
    *,
    inventory: Inventory,
    intel_provider: ThreatIntelProvider,
    policy: Policy,
    batch_clock,
) -> Decision:
    ctx = resolve_context(group, inventory, policy)
    intel = intel_provider.get(group.cve)
    ssvc = decide(group, ctx, intel)
    deadline, forensic = deadline_and_flags(ssvc, ctx, intel, policy)
    reasons = human_reasons(group, ctx, forensic)
    mitigation = mitigation_for(group, ctx)
    start = clock_start(batch_clock, intel)
    images = [f.asset.images_affected for f in group.findings if f.asset.images_affected is not None]

    return Decision(
        group_id=group.group_id,
        fingerprint=group.fingerprint,
        finding_ids=group.finding_ids,
        lane=group.lane,
        root_cause=group.root_cause,
        cve=group.cve,
        cwe=next((f.cwe for f in group.findings if f.cwe), None),
        title=group.findings[0].title,
        package_name=group.package.name if group.package else None,
        package_scope=group.package.scope if group.package else None,
        package_version=group.package.version if group.package else None,
        fixed_version=group.fixed_version,
        repo=next((f.asset.repo for f in group.findings if f.asset.repo), None),
        exposed=ctx.exposed,
        assets=sorted({inv.affected_asset_key(f, inventory) for f in group.findings}),
        images_affected=max(images) if images else None,
        owner=ctx.owner,
        kev=bool(intel and intel.kev),
        epss=intel.epss if intel else None,
        clock_start=start,
        inherited=group.inherited,
        cvss_bte=estimate(
            group.findings[0].cvss_base,
            kev=bool(intel and intel.kev),
            exploit_public=any(f.exploit_public for f in group.findings),
            exposed=ctx.exposed,
            in_runtime=ctx.in_runtime,
            running=ctx.running,
            mission=ctx.mission,
        ),
        ssvc=ssvc,
        vex=initial_vex(group, ctx, mitigation),
        autonomy_level=autonomy(ssvc.decision, reasons),
        human_required_reasons=reasons,
        manipulation_suspected=group.manipulation_suspected,
        forensic_triage_required=forensic,
        due_dates=due_dates(start, deadline, ctx.exposed),
        deadline_basis=deadline.basis,
        mitigation=mitigation,
        reassessment_triggers=reassessment_triggers(ctx),
    )


def verify(
    result: IngestResult,
    *,
    inventory: Inventory,
    intel_provider: ThreatIntelProvider,
    policy: Policy,
) -> list[Decision]:
    groups = group_findings(result.findings, inventory)
    decisions = [
        decide_group(
            g,
            inventory=inventory,
            intel_provider=intel_provider,
            policy=policy,
            batch_clock=result.clock_start,
        )
        for g in groups
    ]
    # Más urgente primero; dentro de la misma decisión, mayor EPSS primero.
    return sorted(decisions, key=lambda d: (-d.ssvc.decision.rank, -(d.epss or -1.0)))
