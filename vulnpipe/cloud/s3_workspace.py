"""Carpeta de trabajo respaldada en S3, con concurrencia optimista sobre el ledger.

Cada paso de la nube descarga `ledger.jsonl` y `rules.json` a /tmp, usa el núcleo tal cual
(`Ledger` encadena hashes sobre el archivo local) y al terminar sube el ledger con
**escritura condicional** (`IfMatch` con el ETag leído, o `IfNoneMatch='*'` si no existía).
Si otra ejecución escribió en medio, S3 responde 412 y el paso falla; Step Functions lo
reintenta desde el principio y la cadena de hashes nunca se bifurca ni pierde entradas.

El bucket de evidencia tiene versionado y Object Lock: cada versión del ledger queda retenida.
"""

from __future__ import annotations

import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from vulnpipe.pipeline import Workspace

LEDGER_KEY = "state/ledger.jsonl"
RULES_KEY = "state/rules.json"
RUNBOOKS_KEY = "state/runbooks.json"
SYNCED = {"rules.json": RULES_KEY, "runbooks.json": RUNBOOKS_KEY}


class LedgerConflict(RuntimeError):
    """Otra ejecución actualizó el ledger: hay que reintentar el paso completo."""


def _error_code(exc: Exception) -> str | None:
    return getattr(exc, "response", {}).get("Error", {}).get("Code")


def _download(s3: Any, bucket: str, key: str, path: Path) -> str | None:
    try:
        obj = s3.get_object(Bucket=bucket, Key=key)
    except Exception as exc:  # botocore.ClientError; se compara el código para no depender de botocore
        if _error_code(exc) in ("NoSuchKey", "404"):
            return None
        raise
    path.write_bytes(obj["Body"].read())
    return obj["ETag"]


def _upload(s3: Any, bucket: str, key: str, path: Path, etag: str | None, content_type: str) -> None:
    condition = {"IfMatch": etag} if etag else {"IfNoneMatch": "*"}
    try:
        s3.put_object(Bucket=bucket, Key=key, Body=path.read_bytes(), ContentType=content_type, **condition)
    except Exception as exc:
        if _error_code(exc) in ("PreconditionFailed", "ConditionalRequestConflict"):
            raise LedgerConflict(f"{key} cambió durante la ejecución") from exc
        raise


@contextmanager
def s3_workspace(bucket: str, s3: Any | None = None):
    """Entrega un `Workspace` local con el ledger y las reglas de S3; al salir, los sube."""
    if s3 is None:
        import boto3

        s3 = boto3.client("s3")
    with tempfile.TemporaryDirectory(prefix="vulnpipe-") as tmp:
        ws = Workspace(Path(tmp))
        ledger_etag = _download(s3, bucket, LEDGER_KEY, ws.ledger)
        # Archivos de conocimiento que viven junto al ledger: reglas aprendidas y runbooks.
        synced = {}
        for name, key in SYNCED.items():
            path = ws.output(name)
            etag = _download(s3, bucket, key, path)
            synced[name] = (key, path, etag, path.read_bytes() if path.exists() else None)
        yield ws
        if ws.ledger.exists():
            _upload(s3, bucket, LEDGER_KEY, ws.ledger, ledger_etag, "application/x-ndjson")
        for key, path, etag, before in synced.values():
            if path.exists() and path.read_bytes() != before:
                _upload(s3, bucket, key, path, etag, "application/json")


def upload_outputs(s3: Any, bucket: str, ws: Workspace, names: list[str], prefix: str) -> list[str]:
    """Publica las salidas (report.md, vex.json…) en `<prefix>/` y en `latest/`."""
    keys = []
    for name in names:
        path = ws.output(name)
        if not path.exists():
            continue
        ctype = "text/markdown" if name.endswith(".md") else "application/json"
        for key in (f"{prefix}/{name}", f"latest/{name}"):
            s3.put_object(Bucket=bucket, Key=key, Body=path.read_bytes(), ContentType=ctype)
            keys.append(key)
    return keys
