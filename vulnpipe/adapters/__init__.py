"""Adaptadores de formato: cada escáner habla distinto; el pipeline, un solo idioma.

Cada adaptador traduce su formato al del reto (registros tipo JSON del PDF) dentro de un
`ParsedBatch`. Los adaptadores NO validan cada hallazgo: eso lo hace `ingest.py`, para que
un registro malo se rechace solo sin tumbar el lote. Tampoco leen archivos: reciben los
datos ya cargados y su hash, así sirven igual en local (archivo) y en AWS (objeto de S3).
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

from vulnpipe.models import ScanScope


class ParsedBatch(BaseModel):
    format: str  # "challenge" | "asff"
    batch_id: str
    # Cuándo escaneó el escáner. None si no lo informa: nunca se inventa con la hora actual
    # (el plazo de remediación corre desde aquí; ver ADR-002).
    scanned_at: datetime | None
    scope: ScanScope
    records: list[Any]  # registros sin validar, en la forma del reto
    # Situaciones que no impiden procesar el lote pero que alguien debe ver.
    warnings: list[str] = Field(default_factory=list)


WARN_NO_SCANNED_AT = "sin scanned_at: el plazo correrá desde la hora de recepción"
WARN_NO_SCOPE = "sin scope: este lote no puede cerrar hallazgos por re-escaneo"


def detect_format(data: Any) -> str:
    """Identifica el formato por su estructura. Un formato desconocido se rechaza: no se adivina."""
    if isinstance(data, dict):
        findings = data.get("Findings")
        if isinstance(findings, list) and findings and isinstance(findings[0], dict):
            if "SchemaVersion" in findings[0]:
                return "asff"
        if "findings" in data:
            return "challenge"
    if isinstance(data, list):
        return "challenge"
    raise ValueError("formato no reconocido: se esperaba el JSON del reto o ASFF de Security Hub")


def parse_any(data: Any, *, source_sha256: str) -> ParsedBatch:
    # Importación diferida para evitar ciclos (los adaptadores importan ParsedBatch).
    from vulnpipe.adapters import asff, challenge_json

    fmt = detect_format(data)
    parser = asff.parse if fmt == "asff" else challenge_json.parse
    return parser(data, source_sha256=source_sha256)
