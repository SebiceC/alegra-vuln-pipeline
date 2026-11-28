"""Demo completa y reproducible del ciclo de vida, en modo offline (sin credenciales ni costo).

semana 1 → decisiones humanas → aprendizaje de reglas → aprobación de una regla → semana 2
(cierres y corrección parcial) → semana 3 (regresión y regla aplicada) → barrido con KEV nuevo
→ métricas → integridad del ledger.

La corre el CI en cada push: si algo del ciclo se rompe, el build falla. Fechas fijas para que la
salida sea siempre la misma.

    python scripts/demo.py [carpeta]      (por defecto out/demo)
"""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

from vulnpipe.cli import main

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"


def step(title: str, args: list[str], *, expect: int = 0) -> None:
    print(f"\n=== {title}\n$ vulnpipe {' '.join(args)}", flush=True)
    code = main(args)
    if code != expect:
        raise SystemExit(f"FALLÓ: '{title}' terminó con código {code} (se esperaba {expect})")


def run() -> int:
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "out" / "demo"
    if out.exists():
        shutil.rmtree(out)
    o = ["--out", str(out)]

    step(
        "Semana 1: recepción, verificación, IA offline",
        ["run", str(DATA / "sample_vulns.json"), *o, "--at", "2026-11-27T09:00:00Z", "--llm", "offline"],
    )
    step(
        "Decisión: aprobar el plan de corrección de vuln-001",
        [
            "decide",
            "G-1a2496ff",
            "approve",
            "--by",
            "sebastian",
            "--reason",
            "fix en el sprint",
            *o,
            "--at",
            "2026-11-27T10:00:00Z",
        ],
    )
    step(
        "Decisión: revisión de seguridad del caso manipulado (vuln-003)",
        [
            "decide",
            "G-8b70e9c9",
            "approve",
            "--by",
            "sebastian",
            "--reason",
            "contradicción revisada",
            *o,
            "--at",
            "2026-11-27T10:05:00Z",
        ],
    )
    step(
        "Decisión: asignar dueño a marketing-landing (vuln-010)",
        [
            "decide",
            "G-b070b7d0",
            "assign_owner",
            "--owner",
            "web-marketing",
            "--by",
            "sebastian",
            *o,
            "--at",
            "2026-11-27T10:10:00Z",
        ],
    )
    step(
        "Decisión: aceptar el riesgo de la imagen sin ejecución (vuln-006)",
        [
            "decide",
            "G-6827362e",
            "accept_risk",
            "--until",
            "2027-01-31",
            "--by",
            "sebastian",
            "--reason",
            "imagen sin tareas; se retira",
            *o,
            "--at",
            "2026-11-27T10:15:00Z",
        ],
    )
    step(
        "Aprendizaje: la IA propone reglas a partir de los casos resueltos",
        ["learn", "--llm", "offline", *o, "--at", "2026-11-27T11:00:00Z"],
    )
    step("Una persona aprueba la regla R-001", ["rules", "approve", "R-001", "--by", "sebastian", *o])
    # Las respuestas grabadas (modo offline) cubren la semana 1; las semanas 2 y 3 corren sin IA.
    step(
        "Semana 2: re-escaneo (cierres y corrección parcial)",
        ["run", str(DATA / "rescan_semana2.json"), *o, "--at", "2026-12-04T09:00:00Z", "--llm", "none"],
    )
    step(
        "Semana 3: regresión y regla aprendida aplicada",
        ["run", str(DATA / "rescan_semana3.json"), *o, "--at", "2026-12-11T09:00:00Z", "--llm", "none"],
    )
    step(
        "Barrido: plazos, escalamiento y KEV nuevo",
        ["sweep", *o, "--now", "2026-12-12T09:00:00Z", "--intel-update", str(DATA / "mock_threat_intel_update.json")],
    )
    step("Métricas", ["metrics", *o, "--now", "2026-12-12T09:00:00Z"])
    step("Integridad del ledger", ["verify-ledger", *o])

    # Comprobaciones del ciclo de vida (lo que la demo debe mostrar)
    events = [json.loads(x)["event"] for x in (out / "ledger.jsonl").read_text(encoding="utf-8").splitlines()]
    expected = {
        "human_decision": "decisiones humanas registradas",
        "ai_rule_proposed": "la IA propuso reglas",
        "rule_applied": "la regla aprobada se aplicó a un caso nuevo",
        "state_transition": "transiciones de estado (cierres, regresión)",
        "ai_suggestion": "sugerencias de IA aceptadas por la verificación",
    }
    missing = [desc for ev, desc in expected.items() if ev not in events]
    if missing:
        raise SystemExit("FALLÓ: la demo no mostró " + "; ".join(missing))
    print(f"\nOK  demo completa: {len(events)} entradas en el ledger · salidas en {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(run())
