"""Prompts versionados (anexos del reto). La versión es un hash del contenido y va al ledger."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

PROMPTS_DIR = Path(__file__).resolve().parents[2] / "annexes" / "prompts" / "v1"


class Prompts:
    def __init__(self, directory: Path = PROMPTS_DIR) -> None:
        self.system = (directory / "system.md").read_text(encoding="utf-8").strip()
        tasks_text = (directory / "tasks.md").read_text(encoding="utf-8")
        self.tasks = {
            m.group(1): m.group(2).strip() for m in re.finditer(r"^## (\w+)\n(.*?)(?=^## |\Z)", tasks_text, re.M | re.S)
        }
        digest = hashlib.sha256((self.system + tasks_text).encode("utf-8")).hexdigest()[:12]
        self.version = f"{directory.name}-{digest}"


def untrusted(text: str) -> str:
    """Delimita datos de terceros; neutraliza un intento de cerrar la etiqueta desde los datos."""
    safe = text.replace("</untrusted_data>", "</untrusted_data_>").replace("<untrusted_data>", "<untrusted_data_>")
    return f"<untrusted_data>\n{safe}\n</untrusted_data>"
