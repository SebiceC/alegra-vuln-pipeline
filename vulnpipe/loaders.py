"""Carga y validación de archivos de datos (lotes, inventario, inteligencia de amenazas)."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from vulnpipe.models import Inventory, ScanBatch, ScanScope, ThreatIntelFeed


def read_json(path: str | Path) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def sha256_file(path: str | Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def load_batch(path: str | Path) -> ScanBatch:
    """Carga un lote en formato del reto.

    Acepta dos formas:
    - Sobre con `batch_id`, `scanned_at`, `scope` y `findings` (lo recomendado).
    - Arreglo plano de hallazgos (como en el PDF): sin `scope`, así que nada podrá
      cerrarse por re-escaneo a partir de ese lote (no se cierra lo que no se revisó).
    """
    data = read_json(path)
    if isinstance(data, list):
        return ScanBatch(
            batch_id=f"batch-{sha256_file(path)[:12]}",
            scanned_at=datetime.now(UTC),
            scope=ScanScope(),
            findings=data,
        )
    return ScanBatch.model_validate(data)


def load_inventory(path: str | Path) -> Inventory:
    return Inventory.model_validate(read_json(path))


def load_threat_intel(path: str | Path) -> ThreatIntelFeed:
    return ThreatIntelFeed.model_validate(read_json(path))
