"""Interfaz de línea de comandos de vulnpipe."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from pydantic import ValidationError

from vulnpipe import __version__
from vulnpipe.guard import DEFAULT_GUARD_PATTERNS, load_patterns
from vulnpipe.ingest import ingest_file
from vulnpipe.loaders import load_batch, load_inventory, load_threat_intel
from vulnpipe.policy import DEFAULT_POLICY_PATH, load_policy

DATA_DIR = Path(__file__).resolve().parent.parent / "data"


EXIT_OK = 0
EXIT_INVALID_BATCH = 1  # el lote no se pudo leer, o --strict con rechazos
EXIT_NOTHING_ACCEPTED = 2  # el lote traía registros y no entró ninguno


def _cmd_ingest(args: argparse.Namespace) -> int:
    """Recepción de un lote: aceptados, rechazados, avisos y sospechas de manipulación.

    Códigos de salida (para CI y jobs programados):
      0  se aceptó al menos un hallazgo (los rechazos parciales son un resultado válido)
      1  el lote es inválido, o hubo rechazos con --strict
      2  el lote traía registros y no se aceptó ninguno: casi siempre una falla aguas arriba
    """
    policy = load_policy(args.policy).policy
    patterns = load_patterns(args.patterns)
    try:
        result = ingest_file(args.file, policy=policy, patterns=patterns)
    except (OSError, ValueError) as exc:
        print(f"ERROR         lote inválido: {str(exc).splitlines()[0]}")
        return EXIT_INVALID_BATCH

    print(
        f"lote {result.batch_id} ({result.format}) sha256={result.batch_sha256[:12]}  "
        f"aceptados={len(result.findings)}  rechazados={len(result.rejected)}  "
        f"sospecha={len(result.suspected)}"
    )
    for warning in result.warnings:
        print(f"AVISO         {warning}")
    for item in result.rejected:
        print(f"RECHAZADO     {item.finding_id}  {item.source}  {item.reason}")
    for finding in result.suspected:
        for text in finding.untrusted:
            if text.flags:
                print(f"MANIPULACIÓN  {finding.id}  {text.field}  [{', '.join(text.flags)}]")

    if result.nothing_accepted:
        print(f"ERROR         ningún hallazgo aceptado de {result.total_records} registros")
        return EXIT_NOTHING_ACCEPTED
    if args.strict and result.rejected:
        return EXIT_INVALID_BATCH
    return EXIT_OK


def _cmd_validate(args: argparse.Namespace) -> int:
    """Valida la política y los archivos de datos contra los modelos."""
    checks: list[tuple[str, object]] = [
        ("policy", lambda: load_policy(args.policy)),
        ("inventory", lambda: load_inventory(args.data / "inventory.json")),
        ("threat intel", lambda: load_threat_intel(args.data / "mock_threat_intel.json")),
        ("threat intel update", lambda: load_threat_intel(args.data / "mock_threat_intel_update.json")),
    ]
    for batch in sorted(args.data.glob("*semana*.json")) + [args.data / "sample_vulns.json"]:
        checks.append((f"batch {batch.name}", lambda b=batch: load_batch(b)))

    failed = 0
    for name, check in checks:
        try:
            result = check()
            detail = ""
            if hasattr(result, "findings"):
                detail = f" ({len(result.findings)} hallazgos)"
            elif hasattr(result, "version") and name == "policy":
                detail = f" (versión {result.version})"
            print(f"OK    {name}{detail}")
        except (ValidationError, OSError, ValueError) as exc:
            failed += 1
            print(f"ERROR {name}: {exc}")
    return 1 if failed else 0


def _fmt_hours(hours: float) -> str:
    return f"{hours / 24:.0f}d" if hours >= 48 else f"{hours:.0f}h"


def _cmd_triage(args: argparse.Namespace) -> int:
    """Verificación completa de un lote y, con --state, el ciclo de vida acumulado."""
    from vulnpipe.closure import close_by_rescan
    from vulnpipe.enrich import MockProvider
    from vulnpipe.state import SqliteStore, apply_decisions, reconcile
    from vulnpipe.verify import verify

    policy = load_policy(args.policy).policy
    patterns = load_patterns(args.patterns)
    inventory = load_inventory(args.inventory)
    intel = MockProvider(load_threat_intel(args.intel), *[load_threat_intel(p) for p in args.intel_update])
    try:
        result = ingest_file(args.file, policy=policy, patterns=patterns)
    except (OSError, ValueError) as exc:
        print(f"ERROR         lote inválido: {str(exc).splitlines()[0]}")
        return EXIT_INVALID_BATCH

    decisions = verify(result, inventory=inventory, intel_provider=intel, policy=policy)
    store = SqliteStore(args.state) if args.state else SqliteStore()
    # Lo que se muestra es la decisión efectiva: el lote corregido con lo que el estado ya sabe.
    effective = reconcile(decisions, store)

    print(f"lote {result.batch_id}  grupos={len(decisions)}  reloj={result.clock_start:%Y-%m-%d %H:%M}Z")
    for warning in result.warnings:
        print(f"AVISO  {warning}")
    print(f"{'grupo':<11} {'hallazgos':<20} {'SSVC':<7} {'fila':>4} {'plazo':>5}  {'vence':<16} "
          f"{'VEX':<20} {'aut.':<4} {'dueño':<10} marcas")  # fmt: skip
    for raw, d in zip(decisions, effective, strict=True):
        due = d.due_dates["fix"]
        overdue = " VENCIDO" if due < result.clock_start else ""
        hours = (raw.due_dates["fix"] - (raw.clock_start or result.clock_start)).total_seconds() / 3600
        marks = [
            m
            for m, on in (("manipulación", d.manipulation_suspected), ("forense", d.forensic_triage_required))
            if on
        ]
        print(
            f"{d.group_id:<11} {','.join(d.finding_ids):<20} {d.ssvc.decision.value.upper():<7} "
            f"{d.ssvc.table_row:>4} {_fmt_hours(hours):>5}  {due:%Y-%m-%d}{overdue:<8} "
            f"{d.vex.status.value:<20} {d.autonomy_level.value:<4} {d.owner:<10} {' '.join(marks)}"
        )

    at = result.received_at
    changes = apply_decisions(decisions, store, at=at)
    changes += close_by_rescan(result, decisions, store, inventory, at=at)
    if args.state:
        print(f"\nestado: {args.state} ({len(store.all())} grupos)")
    for change in changes:
        origin = change.from_status.value if change.from_status else "nuevo"
        target = change.to_status.value
        print(f"CAMBIO {change.group_id}  {origin} → {target}  ({change.actor}: {change.reason})")
    store.close()
    if result.nothing_accepted:
        return EXIT_NOTHING_ACCEPTED
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="vulnpipe", description=__doc__)
    parser.add_argument("--version", action="version", version=f"vulnpipe {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_validate = sub.add_parser("validate", help="valida política y datos")
    p_validate.add_argument("--policy", type=Path, default=DEFAULT_POLICY_PATH)
    p_validate.add_argument("--data", type=Path, default=DATA_DIR)
    p_validate.set_defaults(func=_cmd_validate)

    p_ingest = sub.add_parser("ingest", help="recibe un lote: valida, normaliza y revisa manipulación")
    p_ingest.add_argument("file", type=Path)
    p_ingest.add_argument("--policy", type=Path, default=DEFAULT_POLICY_PATH)
    p_ingest.add_argument("--patterns", type=Path, default=DEFAULT_GUARD_PATTERNS)
    p_ingest.add_argument("--strict", action="store_true", help="falla (código 1) ante cualquier rechazo")
    p_ingest.set_defaults(func=_cmd_ingest)

    p_triage = sub.add_parser("triage", help="verifica un lote: SSVC, plazos, VEX, autonomía y ciclo de vida")
    p_triage.add_argument("file", type=Path)
    p_triage.add_argument("--state", type=Path, help="estado persistente (SQLite); sin él, en memoria")
    p_triage.add_argument("--inventory", type=Path, default=DATA_DIR / "inventory.json")
    p_triage.add_argument("--intel", type=Path, default=DATA_DIR / "mock_threat_intel.json")
    p_triage.add_argument("--intel-update", type=Path, action="append", default=[])
    p_triage.add_argument("--policy", type=Path, default=DEFAULT_POLICY_PATH)
    p_triage.add_argument("--patterns", type=Path, default=DEFAULT_GUARD_PATTERNS)
    p_triage.set_defaults(func=_cmd_triage)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
