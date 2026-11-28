"""Adaptador del formato del reto (el JSON del PDF), con o sin sobre de lote."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, ValidationError

from vulnpipe.adapters import WARN_NO_SCANNED_AT, WARN_NO_SCOPE, ParsedBatch
from vulnpipe.models import ScanScope


class _Envelope(BaseModel):
    """Sobre del lote. Estricto: una clave desconocida (p. ej. `scaned_at`) es un error,
    no algo que se ignora en silencio."""

    model_config = ConfigDict(extra="forbid")

    batch_id: str | None = None
    scanned_at: datetime | None = None
    scope: ScanScope | None = None
    findings: list[Any]


def _warnings(scanned_at: datetime | None, scope: ScanScope | None) -> list[str]:
    warnings = []
    if scanned_at is None:
        warnings.append(WARN_NO_SCANNED_AT)
    if scope is None or not (scope.repos or scope.images or scope.host_groups):
        warnings.append(WARN_NO_SCOPE)
    return warnings


def parse(data: Any, *, source_sha256: str) -> ParsedBatch:
    """Dos formas aceptadas:

    - Sobre con `batch_id`, `scanned_at`, `scope` y `findings` (recomendado).
    - Arreglo plano de hallazgos (como en el PDF): sin fecha ni alcance. Se procesa, pero
      con avisos explícitos: el plazo corre desde la recepción y nada puede cerrarse a
      partir de este lote (no se cierra lo que no se revisó).
    """
    default_id = f"batch-{source_sha256[:12]}"

    if isinstance(data, list):
        return ParsedBatch(
            format="challenge",
            batch_id=default_id,
            scanned_at=None,
            scope=ScanScope(),
            records=data,
            warnings=_warnings(None, None),
        )

    if isinstance(data, dict):
        try:
            envelope = _Envelope.model_validate(data)
        except ValidationError as exc:
            raise ValueError(f"sobre del lote inválido: {exc}") from exc
        return ParsedBatch(
            format="challenge",
            batch_id=envelope.batch_id or default_id,
            scanned_at=envelope.scanned_at,
            scope=envelope.scope or ScanScope(),
            records=envelope.findings,
            warnings=_warnings(envelope.scanned_at, envelope.scope),
        )

    raise ValueError("el lote del reto debe ser una lista de hallazgos o un objeto con 'findings'")
