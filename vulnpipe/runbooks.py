"""Runbooks: lo que funcionó una vez queda escrito para la próxima.

Cuando un PR de corrección se **fusiona** (pasó el CI obligatorio), el pipeline registra un runbook
para ese paquete: qué se cambió, de qué versión a cuál, qué validó el cambio y en qué caso. Si el
re-escaneo confirma la corrección, el runbook pasa a "confirmado".

Para qué sirve (misión del cargo: "cada alerta investigada se convierte en un runbook"):
- el issue de un caso nuevo del mismo paquete muestra el runbook: el equipo ya sabe qué hacer;
- el borrador del PR siguiente cita la corrección que ya funcionó;
- es evidencia de que el cambio estándar preaprobado funciona en la práctica (ISO 27002 8.32).

El runbook describe hechos verificados (PR fusionado, CI verde, re-escaneo); no contiene texto
libre del escáner. Vive junto al ledger (`state/runbooks.json`) y se publica como `runbooks.md`.
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

from pydantic import BaseModel, Field

from vulnpipe.tickets import md_escape


class Runbook(BaseModel):
    id: str
    package: str
    ecosystem: str | None = None
    from_version: str
    to_version: str
    change: str  # patch | minor | major
    vulnerabilities: list[str] = Field(default_factory=list)
    cases: list[str] = Field(default_factory=list)
    steps: list[str] = Field(default_factory=list)
    validated_by: str
    pr: str
    merged_at: datetime
    merged_automatically: bool
    confirmed_by_rescan: bool = False
    test_plan: str | None = None


class RunbookBook:
    def __init__(self, path: Path) -> None:
        self.path = path
        raw = json.loads(path.read_text(encoding="utf-8")) if path.exists() else []
        self.runbooks: list[Runbook] = [Runbook.model_validate(r) for r in raw]

    def save(self) -> None:
        data = [r.model_dump(mode="json") for r in self.runbooks]
        self.path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")

    def find(self, package: str | None) -> list[Runbook]:
        return [r for r in self.runbooks if package and r.package == package]

    def has_pr(self, pr: str) -> bool:
        return any(r.pr == pr for r in self.runbooks)

    def add(self, runbook: Runbook) -> bool:
        if self.has_pr(runbook.pr):
            return False
        self.runbooks.append(runbook)
        return True

    def confirm(self, case: str) -> list[Runbook]:
        """El re-escaneo confirmó la corrección del caso: el runbook pasa a confirmado."""
        confirmed = []
        for i, r in enumerate(self.runbooks):
            if case in r.cases and not r.confirmed_by_rescan:
                self.runbooks[i] = r.model_copy(update={"confirmed_by_rescan": True})
                confirmed.append(self.runbooks[i])
        return confirmed


def render(book: RunbookBook) -> str:
    """runbooks.md: una ficha por runbook, legible por el equipo."""
    lines = ["# Runbooks de corrección", "",
             "Generados por vulnpipe cuando un PR de corrección se fusiona con el CI en verde.", ""]  # fmt: skip
    if not book.runbooks:
        return "\n".join([*lines, "_Todavía no hay runbooks._", ""])
    for r in sorted(book.runbooks, key=lambda x: (x.package, x.merged_at)):
        status = "✅ confirmado por re-escaneo" if r.confirmed_by_rescan else "⏳ pendiente del re-escaneo"
        lines += [
            f"## {r.id} · `{md_escape(r.package)}` {md_escape(r.from_version)} → {md_escape(r.to_version)}",
            "",
            f"- **Estado:** {status} · cambio **{r.change}** · "
            f"{'fusionado automáticamente (cambio estándar preaprobado)' if r.merged_automatically else 'fusionado por una persona'}",  # noqa: E501
            f"- **Vulnerabilidades:** {', '.join(md_escape(v) for v in r.vulnerabilities) or '-'} · casos: {', '.join(r.cases)}",  # noqa: E501
            f"- **Validado por:** {md_escape(r.validated_by)} · PR: {r.pr} · fusionado: {r.merged_at:%Y-%m-%d %H:%M} UTC",  # noqa: E501
            "- **Pasos:**",
            *[f"  {i}. {md_escape(s)}" for i, s in enumerate(r.steps, 1)],
        ]
        if r.test_plan:
            lines.append(f"- **Plan de prueba:** {md_escape(r.test_plan)}")
        lines.append("")
    return "\n".join(lines)
