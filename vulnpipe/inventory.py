"""Búsquedas en el inventario de activos (NIST 800-53 CM-8), compartidas por F3.

El escáner nombra los activos a su manera (repo, servicio, imagen con etiqueta, grupo de
hosts). Aquí se traduce cada forma al activo del inventario, que es la fuente de verdad.
"""

from __future__ import annotations

from vulnpipe.models import Asset, Finding, Inventory, Lane, ScanScope


def _name(image: str) -> str:
    """Nombre de una imagen sin la etiqueta: 'billing-api:2026.12.1' → 'billing-api'."""
    return image.rsplit(":", 1)[0] if ":" in image else image


def by_id(inventory: Inventory, asset_id: str) -> Asset | None:
    return next((a for a in inventory.assets if a.id == asset_id), None)


def by_image(inventory: Inventory, image: str) -> Asset | None:
    """Coincidencia exacta primero; luego por nombre, salvo en imágenes base.

    En una imagen base la etiqueta ES la identidad (company/base-node:20 no es :22);
    en un servicio la etiqueta es solo la versión desplegada.
    """
    for a in inventory.assets:
        if image in (a.id, a.image, a.deployed_image):
            return a
    name = _name(image)
    for a in inventory.assets:
        if a.kind == "base_image":
            continue
        if name in {_name(x) for x in (a.id, a.image, a.deployed_image) if x}:
            return a
    return None


def for_finding(finding: Finding, inventory: Inventory) -> Asset | None:
    """Activo del inventario que el hallazgo menciona directamente."""
    ref = finding.asset
    if finding.lane is Lane.CODE and ref.repo:
        return next((a for a in inventory.assets if a.repo == ref.repo), None)
    if finding.lane is Lane.OS_HOST and ref.host_group:
        return by_id(inventory, ref.host_group)
    if ref.base_image:
        return by_id(inventory, ref.base_image)
    if ref.service:
        return by_id(inventory, ref.service)
    if ref.image:
        return by_image(inventory, ref.image)
    return None


def affected_asset_key(finding: Finding, inventory: Inventory) -> str:
    """Identificador del activo afectado: el id del inventario o, si no está, lo que dice el escáner."""
    asset = for_finding(finding, inventory)
    if asset:
        return asset.id
    ref = finding.asset
    return ref.repo or ref.base_image or ref.service or ref.image or ref.host_group or "desconocido"


def in_scope(asset_key: str, scope: ScanScope, inventory: Inventory) -> bool:
    """¿El escaneo revisó este activo? Solo lo revisado puede cerrarse (G2)."""
    asset = by_id(inventory, asset_key)
    if asset is None:
        return asset_key in scope.repos or asset_key in scope.images or asset_key in scope.host_groups
    if asset.repo and asset.repo in scope.repos:
        return True
    if asset.id in scope.host_groups:
        return True
    for image in scope.images:
        found = by_image(inventory, image)
        if found is not None and found.id == asset.id:
            return True
    return False
