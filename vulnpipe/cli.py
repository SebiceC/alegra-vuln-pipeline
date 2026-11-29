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
            m for m, on in (("manipulación", d.manipulation_suspected), ("forense", d.forensic_triage_required)) if on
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


# ---------------------------------------------------------------------------
# F4: comandos sobre una carpeta de trabajo (estado + ledger + salidas)
# ---------------------------------------------------------------------------


def _add_env_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--out", type=Path, default=Path("out"), help="carpeta de trabajo (estado, ledger, salidas)")
    p.add_argument("--policy", type=Path, default=DEFAULT_POLICY_PATH)
    p.add_argument("--patterns", type=Path, default=DEFAULT_GUARD_PATTERNS)
    p.add_argument("--inventory", type=Path, default=DATA_DIR / "inventory.json")
    p.add_argument("--intel", type=Path, default=DATA_DIR / "mock_threat_intel.json")
    p.add_argument("--intel-update", type=Path, action="append", default=[])


def _open(args: argparse.Namespace):
    from vulnpipe.pipeline import Workspace, load_env

    env = load_env(
        policy=args.policy,
        patterns=args.patterns,
        inventory=args.inventory,
        intel=args.intel,
        intel_updates=args.intel_update,
    )
    ws = Workspace(args.out)
    store, ledger = ws.open(env)
    return env, ws, store, ledger


def _parse_dt(value: str | None):
    from datetime import UTC, datetime

    if value is None:
        return datetime.now(UTC)
    dt = datetime.fromisoformat(value)
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def _finish(ws, store, ledger, env, now) -> None:
    from vulnpipe.outputs import write_outputs

    written = write_outputs(ws, store, ledger, env, now=now)
    store.close()
    print(f"salidas en {ws.root}: {', '.join(written[:5])}")


def _cmd_run(args: argparse.Namespace) -> int:
    """Ejecución completa: recepción, verificación, estado, cierre, ledger y salidas."""
    import os

    from vulnpipe.pipeline import run_batch
    from vulnpipe.rules import RuleBook

    env, ws, store, ledger = _open(args)
    at = _parse_dt(args.at) if args.at else None
    rulebook = RuleBook(ws.output("rules.json"))
    try:
        result = run_batch(
            args.file.read_bytes(),
            env,
            store,
            ledger,
            received_at=at,
            rules=rulebook.active((at or _parse_dt(None)).date()),
        )
    except (OSError, ValueError) as exc:
        store.close()
        print(f"ERROR         lote inválido: {str(exc).splitlines()[0]}")
        return EXIT_INVALID_BATCH
    ing = result.ingest
    print(
        f"lote {ing.batch_id}: {len(ing.findings)} hallazgos → {len(result.decisions)} grupos "
        f"en {result.processing_ms:.0f} ms · rechazados={len(ing.rejected)} · sospecha={len(ing.suspected)}"
    )
    for warning in ing.warnings:
        print(f"AVISO   {warning}")
    for change in result.changes:
        origin = change.from_status.value if change.from_status else "nuevo"
        print(f"CAMBIO  {change.group_id}  {origin} → {change.to_status.value}  ({change.actor}: {change.reason})")
    for d in result.decisions:
        for rule_id in d.rules_applied:
            print(f"REGLA   {d.group_id}  {rule_id} aplicada (dueño: {d.owner})")

    llm = args.llm or env.policy.policy.ai.provider
    if llm != "none":
        from vulnpipe.agent.providers import ProviderError, make_provider
        from vulnpipe.agent.runner import run_agent

        try:
            provider = make_provider(llm)
        except (ProviderError, ImportError) as exc:
            print(f"AVISO   IA no disponible ({exc}); se sigue en modo determinista")
        else:
            override = _model_override(args)
            for line in run_agent(result, env, store, ledger, provider, at=ing.received_at, override=override):
                print(f"IA      {line}")

    if args.live:
        from vulnpipe.tickets import GitHubIssuesSink, UrllibGitHubClient, build_tickets

        token, repo = os.environ.get("GITHUB_TOKEN"), args.repo or os.environ.get("GITHUB_REPOSITORY")
        if not token or not repo:
            print("ERROR   --live necesita GITHUB_TOKEN y --repo (o GITHUB_REPOSITORY)")
            store.close()
            return EXIT_INVALID_BATCH
        for line in GitHubIssuesSink(UrllibGitHubClient(token), repo).sync(build_tickets(store.all(), ing.received_at)):
            print(f"ISSUE   {line}")

    _finish(ws, store, ledger, env, ing.received_at)
    return EXIT_NOTHING_ACCEPTED if ing.nothing_accepted else EXIT_OK


def _cmd_decide(args: argparse.Namespace) -> int:
    """Registra una decisión humana (G3)."""
    from vulnpipe.decisions import HumanDecisionError, apply_human_decision
    from vulnpipe.models import HumanAction, HumanDecision

    env, ws, store, ledger = _open(args)
    now = _parse_dt(args.at)
    try:
        decision = HumanDecision(
            group_id=args.group,
            action=HumanAction(args.action),
            by=args.by,
            reason=args.reason,
            until=_parse_dt(args.until).date() if args.until else None,
            evidence=args.evidence,
            owner=args.owner,
            ts=now,
        )
        state = apply_human_decision(
            decision,
            store,
            policy=env.policy.policy,
            inventory=env.inventory,
            ledger=ledger,
            repos_dir=env.repos_dir,
        )
    except (HumanDecisionError, ValidationError, ValueError) as exc:
        store.close()
        print(f"RECHAZADA  {args.group} {args.action}: {str(exc).splitlines()[0]}")
        return EXIT_INVALID_BATCH
    print(f"OK  {state.group_id} {args.action} por {args.by} → {state.vex_status.value}")
    _finish(ws, store, ledger, env, now)
    return EXIT_OK


def _cmd_sweep(args: argparse.Namespace) -> int:
    """Barrido programado (G4): plazos, escalamiento, KEV nuevo, aceptaciones vencidas, heartbeat."""
    from vulnpipe.sweep import sweep

    env, ws, store, ledger = _open(args)
    now = _parse_dt(args.now)
    events = sweep(
        store,
        policy=env.policy.policy,
        intel_provider=env.intel,
        inventory=env.inventory,
        ledger=ledger,
        now=now,
    )
    for e in events:
        target = f" → escalar a {e.escalate_to}" if e.escalate_to else ""
        print(f"{e.kind:<24} {e.group_id or '-':<11} {e.detail}{target}")
    print(f"{len(events)} eventos")
    _finish(ws, store, ledger, env, now)
    return EXIT_OK


def _cmd_metrics(args: argparse.Namespace) -> int:
    from vulnpipe.metrics import compute

    env, ws, store, ledger = _open(args)
    metrics = compute(store.all(), ledger, env.policy.policy, now=_parse_dt(args.now))
    store.close()
    for key, value in metrics.model_dump(mode="json").items():
        print(f"{key:<32} {value}")
    return EXIT_OK


def _cmd_explain(args: argparse.Namespace) -> int:
    """Por qué un grupo tiene la decisión que tiene: SSVC, plazo, VEX, historial y decisiones humanas."""
    env, ws, store, ledger = _open(args)
    state = store.get(args.group)
    store.close()
    if state is None:
        print(f"no existe el grupo {args.group}")
        return EXIT_INVALID_BATCH
    d = state.last_decision
    ssvc = d.get("ssvc", {})
    print(f"{state.group_id}  hallazgos: {', '.join(state.finding_ids)}  ({state.lane.value if state.lane else '-'})")
    print(f"  estado VEX: {state.vex_status.value}  · autonomía: {state.autonomy_level.value}  · dueño: {state.owner}")
    print(f"  SSVC: {state.ssvc_decision.value} (fila {state.ssvc_row} de la Tabla 9 de CISA)")
    for key, why in (ssvc.get("rationale") or {}).items():
        print(f"    {key:<20} {why}")
    print(f"  plazo: vence {state.due_dates.get('fix')}  · base: {d.get('deadline_basis')}")
    if state.human_required_reasons:
        print(f"  requiere persona: {', '.join(state.human_required_reasons)}")
    print("  historial:")
    for t in state.history:
        origin = t.from_status.value if t.from_status else "nuevo"
        print(f"    {t.ts:%Y-%m-%d %H:%M}  {origin} → {t.to_status.value}  ({t.actor}: {t.reason})")
    for h in state.human_decisions:
        print(f"    {h.ts:%Y-%m-%d %H:%M}  decisión humana: {h.action.value} por {h.by} {h.reason or ''}")
    return EXIT_OK


def _model_override(args: argparse.Namespace):
    """--model / --effort fijan el modelo de TODAS las tareas (corrida comparativa del ADR-004)."""
    from vulnpipe.policy import ModelChoice

    if not (args.model or args.effort):
        return None
    return ModelChoice(model=args.model, effort=args.effort)


def _add_model_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--model", help="modelo de todas las tareas (p. ej. claude-haiku-5-5); por defecto, la política"
    )
    parser.add_argument("--effort", choices=["low", "medium", "high", "xhigh", "max"], help="por defecto, la política")


def _cmd_learn(args: argparse.Namespace) -> int:
    """La IA propone reglas a partir de los casos resueltos por personas (G5b)."""
    from vulnpipe.agent.learn import propose_rules
    from vulnpipe.agent.providers import ProviderError, make_provider
    from vulnpipe.rules import RuleBook

    env, ws, store, ledger = _open(args)
    try:
        provider = make_provider(args.llm or env.policy.policy.ai.provider)
    except (ProviderError, ImportError) as exc:
        store.close()
        print(f"ERROR   IA no disponible: {exc}")
        return EXIT_INVALID_BATCH
    _, log = propose_rules(
        store,
        provider,
        RuleBook(ws.output("rules.json")),
        ledger,
        now=_parse_dt(args.at),
        ai_policy=env.policy.policy.ai,
        override=_model_override(args),
    )
    store.close()
    for line in log:
        print(line)
    print(
        "Las reglas propuestas no se aplican hasta que una persona las apruebe: vulnpipe rules approve <id> --by <id>"
    )
    return EXIT_OK


def _cmd_rules(args: argparse.Namespace) -> int:
    from vulnpipe.models import RuleStatus
    from vulnpipe.rules import RuleBook

    env, ws, store, ledger = _open(args)
    store.close()
    book = RuleBook(ws.output("rules.json"))
    if args.rules_cmd == "list":
        for r in book.rules:
            print(f"{r.id}  {r.status.value:<9} {r.effect.value:<32} {r.match}  {r.params}  — {r.description}")
        return EXIT_OK
    status = RuleStatus.ACTIVE if args.rules_cmd == "approve" else RuleStatus.RETIRED
    rule = book.set_status(args.rule_id, status, by=args.by)
    book.save()
    ledger.append(
        f"rule_{args.rules_cmd}", ts=_parse_dt(args.at), actor=f"human:{args.by}", payload=rule.model_dump(mode="json")
    )
    print(f"{rule.id} → {rule.status.value} por {args.by}")
    return EXIT_OK


def _cmd_verify_ledger(args: argparse.Namespace) -> int:
    from vulnpipe.ledger import verify_ledger

    path = args.path or (args.out / "ledger.jsonl")
    check = verify_ledger(path)
    if check.ok:
        print(f"OK  ledger íntegro: {check.count} entradas encadenadas ({path})")
        return EXIT_OK
    print(f"ERROR  ledger alterado en la entrada {check.broken_at}: {check.reason}")
    return EXIT_INVALID_BATCH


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

    p_run = sub.add_parser("run", help="ejecución completa con estado, ledger y salidas")
    p_run.add_argument("file", type=Path)
    p_run.add_argument("--at", help="hora de recepción (ISO); por defecto, ahora")
    p_run.add_argument("--live", action="store_true", help="crea/actualiza issues reales en GitHub")
    p_run.add_argument("--repo", help="owner/repo para --live")
    p_run.add_argument("--llm", choices=["none", "offline", "bedrock", "anthropic"], help="por defecto, la política")
    _add_model_args(p_run)
    _add_env_args(p_run)
    p_run.set_defaults(func=_cmd_run)

    p_decide = sub.add_parser("decide", help="registra una decisión humana")
    p_decide.add_argument("group")
    p_decide.add_argument(
        "action",
        choices=[
            "approve",
            "reject",
            "accept_risk",
            "retire",
            "confirm_not_affected",
            "mark_false_positive",
            "assign_owner",
        ],
    )
    p_decide.add_argument("--owner", help="equipo dueño (assign_owner)")
    p_decide.add_argument("--by", required=True)
    p_decide.add_argument("--reason")
    p_decide.add_argument("--until", help="fecha de revisión (accept_risk)")
    p_decide.add_argument("--evidence", help="sbom:<activo> o code:<repo>/<archivo>")
    p_decide.add_argument("--at", help="hora de la decisión (ISO); por defecto, ahora")
    _add_env_args(p_decide)
    p_decide.set_defaults(func=_cmd_decide)

    p_sweep = sub.add_parser("sweep", help="barrido: plazos, escalamiento, KEV, aceptaciones, heartbeat")
    p_sweep.add_argument("--now", help="hora del barrido (ISO); por defecto, ahora")
    _add_env_args(p_sweep)
    p_sweep.set_defaults(func=_cmd_sweep)

    p_metrics = sub.add_parser("metrics", help="métricas del tratamiento")
    p_metrics.add_argument("--now")
    _add_env_args(p_metrics)
    p_metrics.set_defaults(func=_cmd_metrics)

    p_explain = sub.add_parser("explain", help="explica la decisión de un grupo")
    p_explain.add_argument("group")
    _add_env_args(p_explain)
    p_explain.set_defaults(func=_cmd_explain)

    p_learn = sub.add_parser("learn", help="la IA propone reglas a partir de casos resueltos por personas")
    p_learn.add_argument("--llm", choices=["offline", "bedrock", "anthropic"])
    _add_model_args(p_learn)
    p_learn.add_argument("--at")
    _add_env_args(p_learn)
    p_learn.set_defaults(func=_cmd_learn)

    p_rules = sub.add_parser("rules", help="lista, aprueba o retira reglas aprendidas")
    rules_sub = p_rules.add_subparsers(dest="rules_cmd", required=True)
    for name in ("list", "approve", "retire"):
        p = rules_sub.add_parser(name)
        if name != "list":
            p.add_argument("rule_id")
            p.add_argument("--by", required=True)
        p.add_argument("--at")
        _add_env_args(p)
        p.set_defaults(func=_cmd_rules)

    p_verify = sub.add_parser("verify-ledger", help="verifica la cadena de hashes del ledger")
    p_verify.add_argument("path", type=Path, nargs="?")
    p_verify.add_argument("--out", type=Path, default=Path("out"))
    p_verify.set_defaults(func=_cmd_verify_ledger)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
