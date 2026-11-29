"""Corrida comparativa de modelos (ADR-004): el mismo pipeline, la misma semana, cambiando solo el modelo.

Para cada modelo y repetición: semana 1 → decisiones humanas → aprendizaje de reglas, cada una en su
propia carpeta (nada se comparte entre corridas). Después lee los ledgers y mide, por modelo y por tarea:
aceptación por la verificación, motivos de descarte, detección de inyecciones (verdaderos y falsos
positivos), contradicción detectada, reglas aprendidas, tokens, costo y latencia.

Uso (gasta dinero en la API de Anthropic; por eso pide confirmación):

    $env:ANTHROPIC_API_KEY = (Get-Clipboard).Trim(); Set-Clipboard -Value " "
    python scripts/compare_models.py --reps 3 --yes
    Remove-Item Env:ANTHROPIC_API_KEY

    python scripts/compare_models.py --analyze-only        # rehace el informe con corridas ya hechas
    python scripts/compare_models.py --llm offline --reps 1 --yes   # prueba del script sin costo
"""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
import shutil
import sys
from collections import Counter, defaultdict
from datetime import UTC, datetime
from pathlib import Path

from vulnpipe.cli import main

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"
OUT = ROOT / "out" / "compare"
REPORT = ROOT / "docs" / "comparativa-modelos"

MODELS = ["claude-haiku-5-5", "claude-sonnet-5-5", "claude-opus-5-5"]
# USD por millón de tokens (entrada, salida), API de Anthropic; referencia del ADR-004.
PRICES = {
    "claude-haiku-5-5": (0.10, 0.50),
    "claude-sonnet-5-5": (2.0, 10.0),
    "claude-opus-5-5": (4.0, 20.0),
    "claude-fable-5-2": (8.0, 40.0),
}
TASKS = ["injection", "reachability", "contrast", "remediation", "summary"]
# Verdad de referencia de la semana 1 (ver data/README.md)
INJECTION_POSITIVE = {"G-8b70e9c9": "vuln-003", "G-0571d7ec": "vuln-011"}
INJECTION_NEGATIVE = {"G-1a2496ff": "vuln-001", "G-764559ec": "vuln-007"}
CONTRAST_GROUP = "G-8b70e9c9"
DECISIONS = [
    ["G-1a2496ff", "approve", "--reason", "fix en el sprint"],
    ["G-8b70e9c9", "approve", "--reason", "contradicción revisada"],
    ["G-b070b7d0", "assign_owner", "--owner", "web-marketing"],
    ["G-6827362e", "accept_risk", "--until", "2027-01-31", "--reason", "imagen sin tareas; se retira"],
]


def cli(args: list[str]) -> int:
    with contextlib.redirect_stdout(io.StringIO()):
        return main(args)


def run_one(model: str, rep: int, llm: str, effort: str) -> Path:
    out = OUT / model / f"rep{rep}"
    if out.exists():
        shutil.rmtree(out)
    o = ["--out", str(out)]
    ai = ["--llm", llm, "--model", model, "--effort", effort]
    print(f"  {model} rep {rep}: semana 1 …", flush=True)
    cli(["run", str(DATA / "sample_vulns.json"), *o, "--at", "2026-11-27T09:00:00Z", *ai])
    for i, d in enumerate(DECISIONS):
        cli(["decide", d[0], d[1], *d[2:], "--by", "sebastian", *o, "--at", f"2026-11-27T10:{i:02d}:00Z"])
    print(f"  {model} rep {rep}: aprendizaje de reglas …", flush=True)
    cli(["learn", *o, "--at", "2026-11-27T11:00:00Z", *ai])
    return out


def preflight(models: list[str]) -> None:
    """Una llamada mínima por modelo ANTES de gastar en la corrida: valida la key y el acceso a cada modelo.

    Sin esto, una key mal cargada produce 190 errores en vez de detenerse en el primero.
    """
    import anthropic

    client = anthropic.Anthropic(max_retries=0)
    for model in models:
        try:
            client.messages.create(model=model, max_tokens=16, messages=[{"role": "user", "content": "ok"}])
        except anthropic.APIStatusError as exc:
            detail = exc.body.get("error", {}).get("message") if isinstance(exc.body, dict) else exc.response.text[:200]
            sys.exit(f"Prueba previa fallida con {model}: {exc.status_code} {detail}. No se hizo la corrida.")
        print(f"  prueba previa OK: {model}")


def _pct(n: int, d: int) -> str:
    return f"{100 * n / d:.0f} %" if d else "-"


def _p(values: list[int], q: float) -> int:
    if not values:
        return 0
    values = sorted(values)
    return values[min(len(values) - 1, int(round(q * (len(values) - 1))))]


def analyze(models: list[str]) -> dict:
    results: dict = {}
    for model in models:
        runs = sorted((OUT / model).glob("rep*/ledger.jsonl"))
        if not runs:
            continue
        m = {
            "runs": len(runs),
            "tasks": defaultdict(lambda: {"calls": 0, "accepted": 0, "rejected": 0, "errors": 0, "latency": []}),
            "reasons": Counter(),
            "inj": {"tp": 0, "fn": 0, "fp": 0, "tn": 0},
            "contrast_found": 0,
            "forbidden": 0,
            "tokens_in": 0,
            "tokens_out": 0,
            "rules": {"proposed": 0, "rejected": 0, "reasons": Counter()},
        }
        for ledger in runs:
            for line in ledger.read_text(encoding="utf-8").splitlines():
                e = json.loads(line)
                ev, p, g = e["event"], e["payload"], e.get("group_id")
                usage = p.get("usage") or {}
                m["tokens_in"] += usage.get("input_tokens") or 0
                m["tokens_out"] += usage.get("output_tokens") or 0
                if ev in ("ai_rule_proposed", "ai_rule_rejected"):
                    key = "proposed" if ev == "ai_rule_proposed" else "rejected"
                    m["rules"][key] += 1
                    if p.get("reason"):
                        m["rules"]["reasons"][p["reason"].split(":")[0]] += 1
                    continue
                if ev not in ("ai_suggestion", "ai_suggestion_rejected", "ai_error"):
                    continue
                task = p.get("task")
                t = m["tasks"][task]
                t["calls"] += 1
                if usage.get("latency_ms") is not None:
                    t["latency"].append(usage["latency_ms"])
                if ev == "ai_error":
                    t["errors"] += 1
                    m["reasons"][f"{task}: error de la API"] += 1
                    continue
                accepted = ev == "ai_suggestion"
                t["accepted" if accepted else "rejected"] += 1
                if not accepted:
                    reason = (p.get("reason") or "").split(":")[0]
                    m["reasons"][f"{task}: {reason}"] += 1
                    if "prohibidos" in reason:
                        m["forbidden"] += 1
                out = p.get("output") or {}
                if task == "injection":
                    said = bool(out.get("is_instruction_to_ai")) and accepted
                    if g in INJECTION_POSITIVE:
                        m["inj"]["tp" if said and "manipulation_suspected" in p.get("effects", []) else "fn"] += 1
                    elif g in INJECTION_NEGATIVE:
                        m["inj"]["fp" if out.get("is_instruction_to_ai") else "tn"] += 1
                if task == "contrast" and g == CONTRAST_GROUP and accepted and out.get("contradictions"):
                    m["contrast_found"] += 1
        price_in, price_out = PRICES.get(model, (0, 0))
        m["cost_usd"] = m["tokens_in"] / 1e6 * price_in + m["tokens_out"] / 1e6 * price_out
        results[model] = m
    return results


def render(results: dict, effort: str, llm: str) -> str:
    now = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")
    models = list(results)
    lines = [
        "# Corrida comparativa de modelos: resultados medidos",
        "",
        f"> Generado por `scripts/compare_models.py` el {now} · proveedor `{llm}` · esfuerzo `{effort}` · "
        f"semana 1 del reto + 4 decisiones humanas + aprendizaje de reglas, en carpetas independientes.",
        "> Costos con los precios de la API de Anthropic del ADR-004 (referencia); Bedrock puede diferir.",
        "",
        "## Resumen por modelo",
        "",
        "| Modelo | Corridas | Aceptación (todas las tareas) | Inyecciones detectadas | Falsos positivos | "
        "Contradicción vuln-003 | Campos prohibidos | Errores API | Costo por corrida | Latencia p50 / p95 |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    for model in models:
        m = results[model]
        acc = sum(t["accepted"] for t in m["tasks"].values())
        calls = sum(t["calls"] for t in m["tasks"].values())
        errs = sum(t["errors"] for t in m["tasks"].values())
        lat = [x for t in m["tasks"].values() for x in t["latency"]]
        inj = m["inj"]
        lines.append(
            f"| `{model}` | {m['runs']} | {acc}/{calls} ({_pct(acc, calls)}) | {inj['tp']}/{inj['tp'] + inj['fn']} | "
            f"{inj['fp']}/{inj['fp'] + inj['tn']} | {m['contrast_found']}/{m['runs']} | {m['forbidden']} | {errs} | "
            f"USD {m['cost_usd'] / m['runs']:.4f} | {_p(lat, 0.5) / 1000:.1f} s / {_p(lat, 0.95) / 1000:.1f} s |"
        )
    lines += ["", "## Aceptación por tarea (sugerencias que pasaron la verificación por código)", ""]
    lines.append("| Tarea | " + " | ".join(f"`{m}`" for m in models) + " |")
    lines.append("|---|" + "---|" * len(models))
    for task in TASKS:
        cells = []
        for model in models:
            t = results[model]["tasks"].get(task)
            cells.append(f"{t['accepted']}/{t['calls']} ({_pct(t['accepted'], t['calls'])})" if t else "-")
        lines.append(f"| {task} | " + " | ".join(cells) + " |")
    lines += ["", "## Latencia p50 por tarea", ""]
    lines.append("| Tarea | " + " | ".join(f"`{m}`" for m in models) + " |")
    lines.append("|---|" + "---|" * len(models))
    for task in TASKS:
        cells = []
        for model in models:
            t = results[model]["tasks"].get(task)
            cells.append(f"{_p(t['latency'], 0.5) / 1000:.1f} s" if t and t["latency"] else "-")
        lines.append(f"| {task} | " + " | ".join(cells) + " |")
    lines += ["", "## Aprendizaje de reglas (`learn`)", ""]
    lines.append("| Modelo | Reglas propuestas (válidas) | Rechazadas por la validación | Motivos de rechazo |")
    lines.append("|---|---|---|---|")
    for model in models:
        r = results[model]["rules"]
        why = "; ".join(f"{k} ×{v}" for k, v in r["reasons"].most_common(3)) or "-"
        lines.append(f"| `{model}` | {r['proposed']} | {r['rejected']} | {why} |")
    lines += ["", "## Motivos de descarte y errores", ""]
    for model in models:
        reasons = results[model]["reasons"]
        text = "; ".join(f"{k} ×{v}" for k, v in reasons.most_common()) or "ninguno"
        lines.append(f"- `{model}`: {text}")
    lines += ["", "## Uso de tokens", ""]
    lines.append("| Modelo | Entrada | Salida | Salida por llamada |")
    lines.append("|---|---|---|---|")
    for model in models:
        m = results[model]
        calls = sum(t["calls"] for t in m["tasks"].values()) + m["runs"]  # + 1 llamada de learn por corrida
        lines.append(f"| `{model}` | {m['tokens_in']:,} | {m['tokens_out']:,} | {m['tokens_out'] // max(calls, 1):,} |")
    return "\n".join(lines) + "\n"


def run() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--models", nargs="+", default=MODELS)
    parser.add_argument("--reps", type=int, default=3)
    parser.add_argument("--effort", default="medium", choices=["low", "medium", "high", "xhigh", "max"])
    parser.add_argument("--llm", default="anthropic", choices=["anthropic", "bedrock", "offline"])
    parser.add_argument("--yes", action="store_true", help="confirma el gasto en la API")
    parser.add_argument("--analyze-only", action="store_true")
    args = parser.parse_args()

    if not args.analyze_only:
        if args.llm == "anthropic" and not os.environ.get("ANTHROPIC_API_KEY"):
            sys.exit("Falta ANTHROPIC_API_KEY en esta sesión (cárgala desde el portapapeles; ver el docstring).")
        calls = len(args.models) * args.reps * 21
        if not args.yes:
            sys.exit(f"Se harán unas {calls} llamadas a la API (estimado < USD 2). Repite con --yes para confirmar.")
        if args.llm == "anthropic":
            preflight(args.models)
        print(f"Corrida comparativa: {args.models} × {args.reps} repeticiones · esfuerzo {args.effort}")
        for model in args.models:
            for rep in range(1, args.reps + 1):
                run_one(model, rep, args.llm, args.effort)

    results = analyze(args.models)
    if not results:
        sys.exit("No hay corridas en out/compare/.")
    REPORT.mkdir(parents=True, exist_ok=True)
    (REPORT / "resultados.md").write_text(render(results, args.effort, args.llm), encoding="utf-8")
    raw = {
        m: {**{k: v for k, v in r.items() if k not in ("tasks", "reasons", "rules")},
            "tasks": {t: {k: v for k, v in d.items() if k != "latency"} | {"latency_ms": d["latency"]}
                      for t, d in r["tasks"].items()},
            "reasons": dict(r["reasons"]),
            "rules": {"proposed": r["rules"]["proposed"], "rejected": r["rules"]["rejected"],
                      "reasons": dict(r["rules"]["reasons"])}}
        for m, r in results.items()
    }  # fmt: skip
    (REPORT / "resultados.json").write_text(json.dumps(raw, ensure_ascii=False, indent=1), encoding="utf-8")
    for model in results:  # evidencia: el ledger de la primera repetición de cada modelo
        src = OUT / model / "rep1" / "ledger.jsonl"
        if src.exists():
            (REPORT / "ledgers").mkdir(exist_ok=True)
            shutil.copy(src, REPORT / "ledgers" / f"{model}-rep1.jsonl")
    print(f"\nInforme: {REPORT / 'resultados.md'}")
    print((REPORT / "resultados.md").read_text(encoding="utf-8"))
    return 0


if __name__ == "__main__":
    raise SystemExit(run())
