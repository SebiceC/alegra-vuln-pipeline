"""Inteligencia de amenazas: CISA KEV (explotación confirmada) y FIRST EPSS (probabilidad).

Detrás de una interfaz para poder cambiar el proveedor mock por el catálogo KEV y la API de
EPSS reales sin tocar el resto del pipeline. Cada dato conserva su fuente (`source`).
"""

from __future__ import annotations

from typing import Protocol

from vulnpipe.models import ThreatIntel, ThreatIntelFeed


class ThreatIntelProvider(Protocol):
    def get(self, cve: str | None) -> ThreatIntel | None: ...


class MockProvider:
    """Lee los archivos mock. Las actualizaciones (p. ej. un CVE que entra a KEV) pisan al feed base."""

    def __init__(self, feed: ThreatIntelFeed, *updates: ThreatIntelFeed) -> None:
        self._entries: dict[str, ThreatIntel] = {e.cve: e for e in feed.entries}
        for update in updates:
            self._entries.update({e.cve: e for e in update.entries})

    def get(self, cve: str | None) -> ThreatIntel | None:
        # Un hallazgo sin CVE (SAST) no tiene KEV ni EPSS.
        return self._entries.get(cve) if cve else None
