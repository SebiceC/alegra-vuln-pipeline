"""Contexto del activo (NIST 800-53 CM-8): dueño, exposición, misión, SBOM y uso.

El escáner es dato no confiable; el inventario es la fuente de verdad. Cuando falta el
inventario se usa lo que dice el escáner, con un aviso explícito.
"""

from __future__ import annotations

from vulnpipe import inventory as inv
from vulnpipe.models import (
    Asset,
    AssetContext,
    Exposure,
    FindingGroup,
    Inventory,
    Lane,
    MissionPrevalence,
)
from vulnpipe.policy import Policy

_MISSION_ORDER = [MissionPrevalence.MINIMAL, MissionPrevalence.SUPPORT, MissionPrevalence.ESSENTIAL]


def related_assets(group: FindingGroup, inventory: Inventory) -> list[Asset]:
    """Activo de la causa raíz, los que mencionan los hallazgos y, si es imagen base, sus hijos."""
    out: list[Asset] = []

    def add(asset: Asset | None) -> None:
        if asset is not None and asset.id not in {a.id for a in out}:
            out.append(asset)

    root = inv.by_id(inventory, group.root_cause) or next(
        (a for a in inventory.assets if a.repo == group.root_cause), None
    )
    add(root)
    for finding in group.findings:
        add(inv.for_finding(finding, inventory))
    if root is not None and root.kind == "base_image":
        for child in root.children:
            add(inv.by_id(inventory, child))
    return out


def _is_running(asset: Asset) -> bool | None:
    signals = [asset.running_tasks, asset.instances, asset.scheduled]
    if all(s is None for s in signals):
        return None
    return bool((asset.running_tasks or 0) > 0 or (asset.instances or 0) > 0 or asset.scheduled)


def _mission(asset: Asset, policy: Policy) -> MissionPrevalence | None:
    if _is_running(asset) is False:
        return MissionPrevalence.MINIMAL  # sin tareas ni ejecución programada
    if asset.function is None:
        return None
    return policy.mission_by_function.get(asset.function)


def resolve_context(group: FindingGroup, inventory: Inventory, policy: Policy) -> AssetContext:
    assets = related_assets(group, inventory)
    warnings: list[str] = []

    # Dueño: el del activo de la causa raíz (o el primero relacionado) → política por carril → defecto.
    if assets:
        owner, owner_source = assets[0].owner, "inventory"
    elif group.lane.value in policy.lane_owner:
        owner, owner_source = policy.lane_owner[group.lane.value], "lane_policy"
    else:
        owner, owner_source = policy.default_owner, "default"
        warnings.append(f"sin dueño en el inventario para {group.root_cause}: se asigna a {owner}")

    # Exposición: cualquier activo relacionado expuesto a internet.
    if assets:
        exposed_assets = [a for a in assets if a.exposure is Exposure.INTERNET]
        exposed = bool(exposed_assets)
    else:
        exposed_assets = []
        exposed = any(f.asset.internet_facing for f in group.findings)
        warnings.append("activo fuera del inventario: exposición según el escáner")

    # Misión: el máximo entre los activos relacionados.
    missions = [m for m in (_mission(a, policy) for a in assets) if m is not None]
    if missions:
        mission = max(missions, key=_MISSION_ORDER.index)
    else:
        mission = MissionPrevalence.SUPPORT
        warnings.append("función del activo desconocida: misión 'support' (supuesto conservador)")

    # Autenticación de lo expuesto.
    auth_values = [a.auth_required for a in exposed_assets if a.auth_required is not None]
    auth_required = all(auth_values) if auth_values else None
    self_signup = any(a.self_signup for a in exposed_assets) if exposed_assets else None

    # ¿El paquete está en el runtime? Solo código con paquete y con SBOM disponible.
    in_runtime: bool | None = None
    sbom_asset: str | None = None
    package = group.package
    if group.lane is Lane.CODE and package is not None:
        with_sbom = [a for a in assets if a.sbom is not None]
        if with_sbom:
            sbom_holder = with_sbom[0]
            sbom_asset = sbom_holder.id
            names = {entry.rsplit("@", 1)[0] for entry in sbom_holder.sbom or []}
            in_runtime = package.name in names

    running_values = [r for r in (_is_running(a) for a in assets) if r is not None]
    running = any(running_values) if running_values else None

    return AssetContext(
        assets=[a.id for a in assets],
        in_inventory=bool(assets),
        owner=owner,
        owner_source=owner_source,
        exposed=exposed,
        mission=mission,
        auth_required=auth_required,
        self_signup=self_signup,
        in_runtime=in_runtime,
        running=running,
        sbom_asset=sbom_asset,
        warnings=warnings,
    )
