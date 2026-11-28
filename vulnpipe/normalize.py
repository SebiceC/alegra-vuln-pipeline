"""Normalización: de un registro del escáner (`RawFinding`) al modelo canónico (`Finding`).

Reglas clave:
- El texto libre (`title`, `notes`, `advisoryDescription`) se copia a `untrusted`: lo
  controla un tercero y nunca puede bajar el riesgo. `title` además queda en `Finding.title`
  para mostrarlo.
- `exploit_public` es `None` cuando el escáner no lo informa (desconocido ≠ falso).
- El registro original queda intacto en `raw` (evidencia).
"""

from __future__ import annotations

from typing import Any

from vulnpipe.models import (
    AssetRef,
    Category,
    CodeLocation,
    Finding,
    Lane,
    Package,
    RawFinding,
    UntrustedText,
)

# Nombre en el JSON del escáner → nombre en AssetRef.
ASSET_FIELDS = {
    "repo": "repo",
    "service": "service",
    "image": "image",
    "baseImage": "base_image",
    "hostGroup": "host_group",
    "environment": "environment",
    "internetFacing": "internet_facing",
    "team": "team",
    "runningTasks": "running_tasks",
    "imagesAffected": "images_affected",
    "lastDeployed": "last_deployed",
}

UNTRUSTED_FIELDS = ("title", "notes", "advisoryDescription")


def lane_for(category: Category, asset: AssetRef) -> Lane:
    """Carril de tratamiento: quién corrige y cómo (pregunta 2 del reto)."""
    if category is Category.CODE:
        return Lane.CODE
    if asset.host_group:
        return Lane.OS_HOST
    return Lane.OS_CONTAINER


def _package(data: dict[str, Any] | None) -> Package | None:
    if not data:
        return None
    return Package(
        name=data["name"],
        version=data["version"],
        ecosystem=data.get("ecosystem"),
        distro=data.get("distro"),
        fixed_version=data.get("fixedVersion"),
        scope=data.get("scope"),
    )


def normalize(raw: RawFinding) -> Finding:
    data = raw.model_dump()
    category = Category(data["category"])
    asset_in = data.get("asset") or {}
    asset = AssetRef(**{dst: asset_in[src] for src, dst in ASSET_FIELDS.items() if src in asset_in})
    location = CodeLocation(**data["location"]) if data.get("location") else None

    return Finding(
        id=data["id"],
        source=data["source"],
        category=category,
        lane=lane_for(category, asset),
        cve=data.get("cve"),
        cwe=data.get("cwe"),
        cvss_base=data.get("cvss"),
        exploit_public=data["exploitPublic"] if "exploitPublic" in data else None,
        title=data["title"],
        package=_package(data.get("package")),
        location=location,
        asset=asset,
        untrusted=[UntrustedText(field=f, value=str(data[f])) for f in UNTRUSTED_FIELDS if data.get(f)],
        raw=data,
    )
