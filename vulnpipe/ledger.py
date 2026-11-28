"""Ledger: registro append-only con hash encadenado (NIST 800-53 AU-2 / AU-12).

Cada entrada guarda el hash de la anterior. Si alguien edita, borra o reordena una línea,
la cadena se rompe y `verify_ledger` dice en qué entrada. En AWS (F7) el archivo vive en un
bucket con Object Lock, así que tampoco se puede reemplazar entero.

Cada entrada lleva la versión de la política (y, en F6, la del prompt y el modelo): un
auditor puede saber con qué reglas se tomó cada decisión.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from pathlib import Path
from typing import Any

from vulnpipe.models import LedgerEntry

GENESIS = "0" * 64


def _canonical(data: dict[str, Any]) -> bytes:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode()


def entry_hash(entry: LedgerEntry) -> str:
    body = entry.model_dump(mode="json", exclude={"hash"})
    return hashlib.sha256(_canonical(body)).hexdigest()


class Ledger:
    def __init__(self, path: str | Path, *, policy_version: str | None = None) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.policy_version = policy_version
        self._seq, self._prev = -1, GENESIS
        if self.path.exists():
            lines = self.path.read_text(encoding="utf-8").splitlines()
            if lines:
                last = LedgerEntry.model_validate_json(lines[-1])
                self._seq, self._prev = last.seq, last.hash

    def append(
        self,
        event: str,
        *,
        ts: datetime,
        actor: str = "pipeline",
        group_id: str | None = None,
        payload: dict[str, Any] | None = None,
        prompt_version: str | None = None,
        model_id: str | None = None,
    ) -> LedgerEntry:
        draft = LedgerEntry(
            seq=self._seq + 1,
            ts=ts,
            actor=actor,
            event=event,
            group_id=group_id,
            payload=json.loads(_canonical(payload or {})),
            policy_version=self.policy_version,
            prompt_version=prompt_version,
            model_id=model_id,
            prev_hash=self._prev,
            hash="",
        )
        entry = draft.model_copy(update={"hash": entry_hash(draft)})
        with self.path.open("a", encoding="utf-8", newline="\n") as fh:
            fh.write(entry.model_dump_json() + "\n")
        self._seq, self._prev = entry.seq, entry.hash
        return entry

    def entries(self) -> list[LedgerEntry]:
        if not self.path.exists():
            return []
        return [LedgerEntry.model_validate_json(x) for x in self.path.read_text(encoding="utf-8").splitlines()]


class LedgerCheck:
    def __init__(self, ok: bool, count: int, broken_at: int | None, reason: str | None) -> None:
        self.ok, self.count, self.broken_at, self.reason = ok, count, broken_at, reason


def verify_ledger(path: str | Path) -> LedgerCheck:
    """Recorre la cadena: cada hash debe ser correcto y apuntar al anterior, con seq consecutivo."""
    path = Path(path)
    if not path.exists():
        return LedgerCheck(False, 0, None, "no existe el ledger")
    prev, count = GENESIS, 0
    for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines()):
        try:
            entry = LedgerEntry.model_validate_json(line)
        except ValueError:
            return LedgerCheck(False, count, line_no, "línea ilegible")
        if entry.seq != line_no:
            return LedgerCheck(False, count, line_no, f"seq {entry.seq} fuera de orden")
        if entry.prev_hash != prev:
            return LedgerCheck(False, count, line_no, "prev_hash no coincide (entrada borrada o reordenada)")
        if entry_hash(entry) != entry.hash:
            return LedgerCheck(False, count, line_no, "hash no coincide (contenido alterado)")
        prev, count = entry.hash, count + 1
    return LedgerCheck(True, count, None, None)
