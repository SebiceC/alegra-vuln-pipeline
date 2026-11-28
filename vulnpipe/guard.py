"""Detector de instrucciones embebidas en datos externos (OWASP LLM01).

Es una SEÑAL, no la defensa. Siempre habrá un texto que lo evada; la defensa real es que
ningún módulo del pipeline puede bajar el riesgo, marcar `not_affected` ni cerrar un hallazgo
por un texto libre (ADR-001). El guard sirve para que una persona vea el intento.

Reglas:
- Nunca modifica el texto original: compara sobre una copia normalizada (el original es evidencia).
- Cualquier flag activa `manipulation_suspected`: un falso positivo solo manda el caso a
  revisión humana; un falso negativo dejaría pasar una manipulación.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from pathlib import Path

import yaml

from vulnpipe.models import Finding

DEFAULT_GUARD_PATTERNS = Path(__file__).resolve().parent.parent / "config" / "guard_patterns.yaml"

PATTERN_GROUPS = ("ai_directed_instruction", "decision_override_attempt", "role_override")
FLAG_INVISIBLE = "invisible_chars"
FLAG_MIXED_SCRIPT = "mixed_script"
_HOMOGLYPH_SCRIPTS = {"CYRILLIC", "GREEK"}


@dataclass(frozen=True)
class GuardPatterns:
    groups: dict[str, tuple[re.Pattern[str], ...]]
    confusables: dict[str, str]


def load_patterns(path: str | Path = DEFAULT_GUARD_PATTERNS) -> GuardPatterns:
    raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    groups: dict[str, tuple[re.Pattern[str], ...]] = {}
    for name in PATTERN_GROUPS:
        patterns = raw.get(name) or []
        if not patterns:
            raise ValueError(f"guard_patterns.yaml: el grupo '{name}' no puede estar vacío")
        groups[name] = tuple(re.compile(p) for p in patterns)
    confusables = {str(k): str(v) for k, v in (raw.get("confusables") or {}).items()}
    if any(len(k) != 1 for k in confusables):
        raise ValueError("guard_patterns.yaml: cada homoglifo debe ser un solo carácter")
    return GuardPatterns(groups=groups, confusables=confusables)


def _script(ch: str) -> str:
    """Primer término del nombre Unicode: LATIN, CYRILLIC, GREEK..."""
    return unicodedata.name(ch, "").split(" ", 1)[0]


def has_invisible_chars(text: str) -> bool:
    """Caracteres de formato (categoría Cf): ancho cero, marcas de dirección, BOM."""
    return any(unicodedata.category(ch) == "Cf" for ch in text)


def has_mixed_script(text: str) -> bool:
    """Una misma palabra mezcla letras latinas con cirílicas o griegas (homoglifos)."""
    for word in re.findall(r"\w+", text):
        scripts = {_script(ch) for ch in word if ch.isalpha()}
        if "LATIN" in scripts and scripts & _HOMOGLYPH_SCRIPTS:
            return True
    return False


def normalize_text(text: str, confusables: dict[str, str]) -> str:
    """Forma canónica solo para comparar contra los patrones."""
    text = unicodedata.normalize("NFKC", text)
    text = "".join(ch for ch in text if unicodedata.category(ch) != "Cf")
    text = "".join(confusables.get(ch, ch) for ch in text)
    text = unicodedata.normalize("NFD", text)
    text = "".join(ch for ch in text if unicodedata.category(ch) != "Mn")  # quita tildes
    return text.casefold()


def scan_text(text: str, patterns: GuardPatterns) -> list[str]:
    flags: list[str] = []
    if has_invisible_chars(text):
        flags.append(FLAG_INVISIBLE)
    if has_mixed_script(text):
        flags.append(FLAG_MIXED_SCRIPT)
    normalized = normalize_text(text, patterns.confusables)
    for name, compiled in patterns.groups.items():
        if any(p.search(normalized) for p in compiled):
            flags.append(name)
    return flags


def apply_guard(finding: Finding, patterns: GuardPatterns) -> Finding:
    """Devuelve una copia con los flags por campo y `manipulation_suspected` actualizado."""
    untrusted = []
    for item in finding.untrusted:
        new_flags = [f for f in scan_text(item.value, patterns) if f not in item.flags]
        untrusted.append(item.model_copy(update={"flags": [*item.flags, *new_flags]}))
    suspected = finding.manipulation_suspected or any(item.flags for item in untrusted)
    return finding.model_copy(update={"untrusted": untrusted, "manipulation_suspected": suspected})
