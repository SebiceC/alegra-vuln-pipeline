"""Recepción (ISO/IEC 30111): de un archivo o evento a hallazgos listos para F3.

Encadena: adaptador de formato → validación por registro → normalización → guard.

Reglas:
- Solo se aceptan fuentes autorizadas por la política (control de hallazgos falsificados,
  NIST 800-53 AC-6). Lo demás se rechaza y queda registrado, nunca se descarta en silencio.
- Un registro malo se rechaza solo: no tumba el lote.
- El alcance es Linux: un paquete de Windows o macOS se rechaza como fuera de alcance.
- `batch_sha256` es el hash de los bytes recibidos (integridad de la entrada, AU-12).
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ValidationError

from vulnpipe.adapters import parse_any
from vulnpipe.guard import GuardPatterns, apply_guard
from vulnpipe.models import Finding, RawFinding, ScanScope
from vulnpipe.normalize import normalize
from vulnpipe.policy import Policy

REQUIRED_FIELDS = ("id", "source", "category", "title", "asset")
NON_LINUX_PREFIXES = ("windows", "macos", "darwin", "osx")


class Rejected(BaseModel):
    finding_id: str | None
    source: str | None
    reason: str


class IngestResult(BaseModel):
    batch_sha256: str
    batch_id: str
    format: str
    scanned_at: datetime | None  # lo que dijo el escáner (None si no lo dijo)
    received_at: datetime  # cuándo lo recibió el pipeline
    scope: ScanScope
    total_records: int
    findings: list[Finding]  # aceptados, normalizados y revisados por el guard
    rejected: list[Rejected]
    warnings: list[str]

    @property
    def suspected(self) -> list[Finding]:
        return [f for f in self.findings if f.manipulation_suspected]

    @property
    def clock_start(self) -> datetime:
        """Desde cuándo corre el plazo: el escaneo si se conoce; si no, la recepción (con aviso)."""
        return self.scanned_at or self.received_at

    @property
    def nothing_accepted(self) -> bool:
        """El lote traía registros y no entró ninguno: casi siempre es una falla, no un lote vacío."""
        return self.total_records > 0 and not self.findings


def _reject_reason(record: Any, policy: Policy, seen_ids: set[str]) -> str | None:
    """Motivo de rechazo de un registro, o None si pasa los controles previos a normalizar."""
    if not isinstance(record, dict):
        return "invalid_finding: el registro no es un objeto"
    if record.get("source") not in policy.sources_allowed:
        return "source_not_allowed"
    missing = [field for field in REQUIRED_FIELDS if not record.get(field) and record.get(field) != {}]
    if missing:
        return f"invalid_finding: faltan {', '.join(missing)}"
    if record["id"] in seen_ids:
        return "duplicate_id"
    distro = str((record.get("package") or {}).get("distro") or "").lower()
    if distro.startswith(NON_LINUX_PREFIXES):
        return f"out_of_scope: plataforma {distro} (el alcance es Linux)"
    return None


def ingest_data(
    data: Any,
    *,
    source_sha256: str,
    policy: Policy,
    patterns: GuardPatterns,
    received_at: datetime | None = None,
) -> IngestResult:
    """Punto de entrada común a local (archivo) y AWS (objeto de S3).

    `received_at` se puede fijar (tests, reprocesos); por defecto es la hora actual.
    """
    batch = parse_any(data, source_sha256=source_sha256)
    findings: list[Finding] = []
    rejected: list[Rejected] = []
    seen_ids: set[str] = set()

    for record in batch.records:
        finding_id = record.get("id") if isinstance(record, dict) else None
        source = record.get("source") if isinstance(record, dict) else None
        reason = _reject_reason(record, policy, seen_ids)
        if reason is None:
            try:
                finding = normalize(RawFinding.model_validate(record))
            except (ValidationError, ValueError, KeyError, TypeError) as exc:
                reason = f"invalid_finding: {type(exc).__name__}: {str(exc).splitlines()[0]}"
        if reason is not None:
            rejected.append(Rejected(finding_id=finding_id, source=source, reason=reason))
            continue
        seen_ids.add(finding.id)
        findings.append(apply_guard(finding, patterns))

    return IngestResult(
        batch_sha256=source_sha256,
        batch_id=batch.batch_id,
        format=batch.format,
        scanned_at=batch.scanned_at,
        received_at=received_at or datetime.now(UTC),
        scope=batch.scope,
        total_records=len(batch.records),
        findings=findings,
        rejected=rejected,
        warnings=batch.warnings,
    )


def ingest_bytes(
    content: bytes, *, policy: Policy, patterns: GuardPatterns, received_at: datetime | None = None
) -> IngestResult:
    source_sha256 = hashlib.sha256(content).hexdigest()
    try:
        # utf-8-sig tolera el BOM que agregan algunos editores en Windows.
        data = json.loads(content.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"el lote no es JSON válido en UTF-8: {exc}") from exc
    return ingest_data(
        data, source_sha256=source_sha256, policy=policy, patterns=patterns, received_at=received_at
    )


def ingest_file(
    path: str | Path, *, policy: Policy, patterns: GuardPatterns, received_at: datetime | None = None
) -> IngestResult:
    return ingest_bytes(Path(path).read_bytes(), policy=policy, patterns=patterns, received_at=received_at)
