"""Estado VEX inicial de cada grupo (OpenVEX), con las reglas del pipeline.

Gana la primera regla que aplique. Los validadores de `VexStatement` impiden, además,
cualquier `not_affected` sin justificación verificada.
"""

from __future__ import annotations

from vulnpipe.models import (
    AssetContext,
    FindingGroup,
    Lane,
    VexJustification,
    VexStatement,
    VexStatus,
)


def action_statement(group: FindingGroup, ctx: AssetContext, mitigation: str | None) -> str:
    package = group.package
    if ctx.running is False:
        return "Retirar la imagen o aceptar el riesgo con fecha de revisión"
    if group.fixed_version is None:
        return f"Sin corrección disponible: {mitigation or 'mitigar'} y reevaluar cuando haya parche"
    name = package.name if package else "el componente"
    if group.lane is Lane.CODE:
        return f"Actualizar {name} a {group.fixed_version}"
    if group.lane is Lane.OS_CONTAINER:
        return f"Reconstruir {group.root_cause} con {name} {group.fixed_version} y redesplegar"
    return f"Nueva AMI con {name} {group.fixed_version} y reemplazo progresivo de nodos"


def initial_vex(group: FindingGroup, ctx: AssetContext, mitigation: str | None = None) -> VexStatement:
    if group.manipulation_suspected:
        return VexStatement(
            status=VexStatus.UNDER_INVESTIGATION,
            impact_statement="Sospecha de manipulación en datos del escáner: revisión de seguridad",
        )
    if group.lane is Lane.CODE and ctx.in_runtime is False:
        return VexStatement(
            status=VexStatus.NOT_AFFECTED,
            justification=VexJustification.COMPONENT_NOT_PRESENT,
            verified_by=f"sbom:{ctx.sbom_asset}",
        )
    return VexStatement(status=VexStatus.AFFECTED, action_statement=action_statement(group, ctx, mitigation))
