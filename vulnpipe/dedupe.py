"""Consolidación: varios hallazgos del mismo problema → un solo grupo.

Clave = CVE (o CWE) + paquete + causa raíz. La causa raíz de un CVE de sistema operativo
en contenedores suele ser la imagen base: por eso vuln-004 (escáner de contenedores) y
vuln-005 (escáner de hosts sobre billing-api) son un solo problema con un solo arreglo.

El `group_id` sale de un hash de la clave, no de un contador: la misma vulnerabilidad cae
en el mismo grupo en cada ejecución (base de la idempotencia y del cierre, G1/G2).
"""

from __future__ import annotations

import hashlib
import json

from vulnpipe import inventory as inv
from vulnpipe.models import Finding, FindingGroup, Inventory, Lane


def fingerprint(key: tuple) -> str:
    return hashlib.sha256(json.dumps(key, sort_keys=True).encode("utf-8")).hexdigest()[:16]


def root_cause(finding: Finding, inventory: Inventory) -> str:
    ref = finding.asset
    if finding.lane is Lane.CODE:
        return ref.repo or ref.service or "desconocido"
    if finding.lane is Lane.OS_HOST:
        return ref.host_group or "desconocido"
    # Contenedores: la causa raíz es la imagen base si se puede resolver.
    if ref.base_image:
        return ref.base_image
    asset = inv.for_finding(finding, inventory)
    if asset is not None:
        if asset.kind == "base_image":
            return asset.id
        return asset.base_image or asset.id
    return ref.image or ref.service or "desconocido"


def group_key(finding: Finding, root: str) -> tuple:
    if finding.lane is Lane.CODE and finding.package is None:
        loc = finding.location
        return ("sast", finding.cwe or "", root, loc.file if loc else "", loc.line if loc else 0)
    package = finding.package.name if finding.package else ""
    return (finding.lane.value, finding.cve or "", package, root)


def _merge(group: FindingGroup) -> FindingGroup:
    """Hereda campos que faltan y registra contradicciones en vez de esconderlas."""
    fixed = {f.id: f.package.fixed_version for f in group.findings if f.package and f.package.fixed_version}
    versions = {f.package.version for f in group.findings if f.package}
    update: dict = {}
    if len(set(fixed.values())) > 1:
        update["conflicts"] = [*group.conflicts, "fixed_version"]
    elif fixed:
        source_id, value = next(iter(fixed.items()))
        update["fixed_version"] = value
        if len(fixed) < len([f for f in group.findings if f.package]):
            update["inherited"] = {**group.inherited, "fixed_version": source_id}
    if len(versions) > 1:
        update["conflicts"] = [*update.get("conflicts", group.conflicts), "package.version"]
    return group.model_copy(update=update)


def group_findings(findings: list[Finding], inventory: Inventory) -> list[FindingGroup]:
    """Agrupa conservando el orden de aparición."""
    groups: dict[str, FindingGroup] = {}
    for finding in findings:
        root = root_cause(finding, inventory)
        fp = fingerprint(group_key(finding, root))
        if fp in groups:
            existing = groups[fp]
            groups[fp] = existing.model_copy(update={"findings": [*existing.findings, finding]})
        else:
            groups[fp] = FindingGroup(
                group_id=f"G-{fp[:8]}",
                fingerprint=fp,
                lane=finding.lane,
                root_cause=root,
                findings=[finding],
            )
    return [_merge(g) for g in groups.values()]
