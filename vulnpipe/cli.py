"""Interfaz de línea de comandos de vulnpipe."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from pydantic import ValidationError

from vulnpipe import __version__
from vulnpipe.loaders import load_batch, load_inventory, load_threat_intel
from vulnpipe.policy import DEFAULT_POLICY_PATH, load_policy

DATA_DIR = Path(__file__).resolve().parent.parent / "data"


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


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="vulnpipe", description=__doc__)
    parser.add_argument("--version", action="version", version=f"vulnpipe {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_validate = sub.add_parser("validate", help="valida política y datos")
    p_validate.add_argument("--policy", type=Path, default=DEFAULT_POLICY_PATH)
    p_validate.add_argument("--data", type=Path, default=DATA_DIR)
    p_validate.set_defaults(func=_cmd_validate)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
