"""Adaptador ASFF (AWS Security Finding Format), como lo exporta Security Hub para Inspector.

Traduce cada hallazgo a la forma del reto, para que exista un solo camino de normalización.
El hallazgo ASFF original se conserva completo en el campo `asff` (evidencia).
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from vulnpipe.adapters import WARN_NO_SCANNED_AT, WARN_NO_SCOPE, ParsedBatch
from vulnpipe.models import ScanScope

SOURCE = "aws-securityhub"


def _first(items: Any) -> dict[str, Any]:
    """Primer elemento de una lista de objetos ASFF, o {} si no hay."""
    if isinstance(items, list) and items and isinstance(items[0], dict):
        return items[0]
    return {}


def _image_of(finding: dict[str, Any]) -> str | None:
    resource = _first(finding.get("Resources"))
    ecr = (resource.get("Details") or {}).get("AwsEcrContainerImage") or {}
    repo, tags = ecr.get("RepositoryName"), ecr.get("ImageTags") or []
    if repo and tags:
        return f"{repo}:{tags[0]}"
    return None


def _translate(finding: dict[str, Any]) -> dict[str, Any]:
    vuln = _first(finding.get("Vulnerabilities"))
    pkg = _first(vuln.get("VulnerablePackages"))
    cvss = _first(vuln.get("Cvss"))
    image = _image_of(finding)

    record: dict[str, Any] = {
        "id": finding.get("Id"),
        "source": SOURCE,
        "category": "os" if pkg.get("PackageManager") == "OS" else "code",
        "title": finding.get("Title"),
        "asset": {"image": image} if image else {},
        "asff": finding,  # original completo
    }
    if vuln.get("Id"):
        record["cve"] = vuln["Id"]
    if cvss.get("BaseScore") is not None:
        record["cvss"] = cvss["BaseScore"]
    if pkg.get("Name"):
        version = pkg.get("Version") or ""
        if pkg.get("Release"):
            version = f"{version}-{pkg['Release']}"
        record["package"] = {"name": pkg["Name"], "version": version}
        if pkg.get("FixedInVersion"):
            record["package"]["fixedVersion"] = pkg["FixedInVersion"]
        # La distro no viene en ASFF: la completa el inventario en F3.
    exploit = vuln.get("ExploitAvailable")
    if exploit in ("YES", "NO"):
        record["exploitPublic"] = exploit == "YES"
    if finding.get("Description"):
        record["advisoryDescription"] = finding["Description"]  # dato no confiable
    return record


def _parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


def parse(data: Any, *, source_sha256: str) -> ParsedBatch:
    findings = data.get("Findings") if isinstance(data, dict) else None
    if not isinstance(findings, list):
        raise ValueError("ASFF inválido: falta la lista 'Findings'")

    records: list[Any] = []
    images: list[str] = []
    times: list[datetime] = []
    for finding in findings:
        if not isinstance(finding, dict):
            records.append(finding)  # ingest.py lo rechazará con su motivo
            continue
        records.append(_translate(finding))
        image = _image_of(finding)
        if image and image not in images:
            images.append(image)
        updated = _parse_time(finding.get("UpdatedAt"))
        if updated:
            times.append(updated)

    # Un export de Security Hub no dice qué se escaneó, solo qué se encontró. Tomar como
    # alcance las imágenes presentes es conservador: nunca permite cerrar algo ausente del lote.
    warnings = []
    if not times:
        warnings.append(WARN_NO_SCANNED_AT)
    if not images:
        warnings.append(WARN_NO_SCOPE)
    return ParsedBatch(
        format="asff",
        batch_id=f"asff-{source_sha256[:12]}",
        scanned_at=max(times) if times else None,
        scope=ScanScope(images=images),
        records=records,
        warnings=warnings,
    )
