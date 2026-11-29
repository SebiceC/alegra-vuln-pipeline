"""Handlers de AWS Lambda (F7). Son finos: adaptan el evento y llaman al MISMO núcleo que la CLI.

Un solo núcleo para local y nube: la diferencia es dónde viven el estado (DynamoDB en vez de
SQLite) y el ledger (S3 con escritura condicional en vez de un archivo local).

| Handler      | Disparo                                   | Hace                                              |
|--------------|-------------------------------------------|---------------------------------------------------|
| `pipeline`   | Step Functions (lote nuevo en S3)          | recepción, guard, verificación, estado, cierre    |
| `agent`      | Step Functions, solo si hay Attend/Act     | tareas de IA verificadas por código (solo suben)  |
| `evidence`   | Step Functions, último paso                | report.md, vex.json, tickets, métricas → S3       |
| `sweep`      | EventBridge Scheduler (diario)             | plazos, escalamiento, KEV nuevo, heartbeat        |
| `decision`   | Function URL con autenticación IAM         | decisión humana; la identidad sale de IAM         |
"""

from __future__ import annotations

import json
import os
import uuid
from contextlib import contextmanager
from datetime import UTC, datetime
from typing import Any

from vulnpipe.cloud.dynamo_store import DynamoStore, StoreLock
from vulnpipe.cloud.s3_workspace import s3_workspace, upload_outputs
from vulnpipe.ledger import Ledger
from vulnpipe.pipeline import DATA_DIR, Env, load_env, rebuild_result, run_batch
from vulnpipe.rules import RuleBook

OUTPUT_NAMES = ["report.md", "vex.json", "tickets.json", "decisions.json", "metrics.json", "runbooks.md"]


# --- utilidades --------------------------------------------------------------


def _log(level: str, message: str, **fields: Any) -> None:
    """Log estructurado en JSON (CloudWatch Logs Insights filtra por group_id o execution)."""
    print(json.dumps({"level": level, "message": message, **fields}, ensure_ascii=False, default=str))


def _now(event: dict) -> datetime:
    """Hora de la ejecución. `at` en el evento permite reproducir la demo con fechas fijas."""
    at = event.get("at")
    if not at:
        return datetime.now(UTC)
    dt = datetime.fromisoformat(at)
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def _env(event: dict | None = None) -> Env:
    # Solo archivos empaquetados con la función: nunca rutas que vengan en el evento.
    updates = [DATA_DIR / os.path.basename(name) for name in (event or {}).get("intel_updates", [])]
    return load_env(intel_updates=[p for p in updates if p.is_file()])


def _store() -> DynamoStore:
    return DynamoStore(os.environ["STATE_TABLE"])


def _s3():
    import boto3

    return boto3.client("s3")


def _batch_location(event: dict) -> tuple[str, str]:
    """Acepta el evento de EventBridge (S3 Object Created) o {bucket, key} directo."""
    detail = event.get("detail") or {}
    if detail:
        return detail["bucket"]["name"], detail["object"]["key"]
    return event["bucket"], event["key"]


def _ledger(ws, env: Env) -> Ledger:
    return Ledger(ws.ledger, policy_version=env.policy.version)


@contextmanager
def _exclusive(store: DynamoStore, s3, event: dict):
    """Candado (una escritura a la vez) + carpeta de trabajo en S3 con escritura condicional."""
    owner = f"{event.get('execution') or 'manual'}:{uuid.uuid4().hex[:8]}"
    with StoreLock(store, "pipeline", owner), s3_workspace(os.environ["EVIDENCE_BUCKET"], s3) as ws:
        yield ws


def _unwrap(event: dict) -> dict:
    """Step Functions entrega {"input": <evento original>, "execution": <nombre>}."""
    if "input" in event:
        return {**event["input"], "execution": event.get("execution")}
    return event


def _put_metrics(values: dict[str, int]) -> None:
    """Métricas propias (namespace vulnpipe) para las alarmas. Si fallan, no tumban el paso.

    Solo con METRICS_ENABLED (lo fija la plantilla): fuera de Lambda no se intenta llamar a AWS.
    """
    if os.environ.get("METRICS_ENABLED") != "true":
        return
    try:
        import boto3

        boto3.client("cloudwatch").put_metric_data(
            Namespace="vulnpipe",
            MetricData=[{"MetricName": k, "Value": v, "Unit": "Count"} for k, v in values.items()],
        )
    except Exception as exc:  # noqa: BLE001 - la métrica es secundaria
        _log("error", "no se pudo publicar la métrica", error=str(exc))


def _github_token(secret_arn: str) -> str:
    import boto3

    value = boto3.client("secretsmanager").get_secret_value(SecretId=secret_arn)["SecretString"]
    try:  # acepta el token solo o {"token": "..."}
        return json.loads(value)["token"]
    except (ValueError, KeyError, TypeError):
        return value.strip()


def _open_fix_prs(store: DynamoStore, ledger: Ledger, ws, repo: str | None, *, now: datetime) -> int:
    """PR de corrección (Low/Medium de código), auto-merge de cambios estándar y runbooks. Devuelve fallos."""
    secret = os.environ.get("GITHUB_PR_TOKEN_SECRET_ARN")
    if not repo or not secret:
        return 0
    from vulnpipe.remediate import GitHubPullRequests, describe, ensure_auto_merge, open_fix_prs, record_merges
    from vulnpipe.runbooks import RunbookBook
    from vulnpipe.tickets import UrllibGitHubClient

    try:
        registry = json.loads((DATA_DIR / "registry" / "versions.json").read_text(encoding="utf-8"))
        ecosystems = {pkg: eco for eco, pkgs in registry.items() if isinstance(pkgs, dict) for pkg in pkgs}
        prs = GitHubPullRequests(UrllibGitHubClient(_github_token(secret)), repo)
        auto = os.environ.get("AUTO_MERGE_ENABLED") == "true"
        results = open_fix_prs(store.all(), prs, repos_dir=DATA_DIR / "repos", registry=registry, auto_merge=auto)
        for r in results:
            store.put(r.state)
            if r.created:
                ledger.append("fix_pr_opened", ts=now, actor="pipeline", group_id=r.state.group_id,
                              payload={"url": r.url, "auto_merge": r.auto_merge})  # fmt: skip
        if auto:
            for url in ensure_auto_merge(store.all(), prs):
                ledger.append("fix_pr_auto_merge_enabled", ts=now, actor="pipeline", payload={"url": url})
        # Lo que se fusionó (pasó el CI) queda como runbook para la próxima vez.
        book = RunbookBook(ws.output("runbooks.json"))
        for rb in record_merges(store.all(), prs, book, ecosystems=ecosystems):
            ledger.append("runbook_recorded", ts=now, actor="pipeline", group_id=rb.cases[0],
                          payload={"runbook": rb.id, "pr": rb.pr, "auto": rb.merged_automatically})  # fmt: skip
        book.save()
    except Exception as exc:  # noqa: BLE001 - un PR fallido no tumba la evidencia
        ledger.append("notification_error", ts=now, payload={"channel": "github-pr", "error": str(exc)[:300]})
        _log("error", "no se pudo abrir el PR de corrección o registrar el runbook", error=str(exc))
        return 1
    if results:
        _log("info", "PR de corrección", prs=describe(results))
    return 0


def _notify(store: DynamoStore, ledger: Ledger, ws, *, now: datetime, title: str, facts: dict) -> None:
    """Issues de GitHub (el board) y resumen a SNS → Slack. Un fallo aquí no tumba la evidencia,
    pero queda en el ledger y en los logs (y la métrica NotificationErrors dispara una alarma)."""
    from vulnpipe import notify
    from vulnpipe.tickets import GitHubIssuesSink, UrllibGitHubClient, build_tickets

    repo, secret = os.environ.get("GITHUB_REPOSITORY"), os.environ.get("GITHUB_TOKEN_SECRET_ARN")
    failures = _open_fix_prs(store, ledger, ws, repo, now=now)
    states = store.all()  # después de los PR: cada issue enlaza su PR
    board = os.environ.get("BOARD_URL") or (f"https://github.com/{repo}/issues?q=label%3Avulnpipe" if repo else None)
    if repo and secret:
        try:
            from vulnpipe.runbooks import RunbookBook

            book = RunbookBook(ws.output("runbooks.json"))
            sink = GitHubIssuesSink(UrllibGitHubClient(_github_token(secret)), repo)
            log = sink.sync(build_tickets(states, now, book))
            ledger.append("tickets_synced", ts=now, payload={"repo": repo, "changes": log[:50]})
        except Exception as exc:  # noqa: BLE001
            failures += 1
            ledger.append("notification_error", ts=now, payload={"channel": "github", "error": str(exc)[:300]})
            _log("error", "no se pudieron sincronizar los issues", error=str(exc))
    topic = os.environ.get("ALERTS_TOPIC_ARN")
    if topic:
        try:
            import boto3

            message = notify.digest(states, now=now, title=title, facts=facts, board_url=board)
            message_id = notify.publish(boto3.client("sns"), topic, message)
            ledger.append("notification_sent", ts=now, payload={"channel": "sns", "message_id": message_id})
        except Exception as exc:  # noqa: BLE001
            failures += 1
            ledger.append("notification_error", ts=now, payload={"channel": "sns", "error": str(exc)[:300]})
            _log("error", "no se pudo publicar el resumen", error=str(exc))
    if repo or topic:
        _put_metrics({"NotificationErrors": failures})


# --- pasos de la state machine -----------------------------------------------


def pipeline(event: dict, context: Any = None) -> dict:
    event = _unwrap(event)
    bucket, key = _batch_location(event)
    env, store, s3 = _env(event), _store(), _s3()
    content = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    at = _now(event)
    with _exclusive(store, s3, event) as ws:
        rules = RuleBook(ws.output("rules.json")).active(at.date())
        result = run_batch(content, env, store, _ledger(ws, env), received_at=at, rules=rules)
    ai = env.policy.policy.ai
    needs_ai = os.environ.get("LLM_PROVIDER", ai.provider) != "none" and any(
        (s := store.get(d.group_id)) is not None
        and s.is_open
        and ({s.ssvc_decision.value} | ({"manipulation"} if s.manipulation_suspected else set())) & set(ai.only_for)
        for d in result.decisions
    )
    out = {
        "bucket": bucket,
        "key": key,
        "at": result.ingest.received_at.isoformat(),
        "batch_id": result.ingest.batch_id,
        "accepted": len(result.ingest.findings),
        "rejected": len(result.ingest.rejected),
        "groups": len(result.decisions),
        "changes": len(result.changes),
        "needs_ai": needs_ai,
        "warnings": result.ingest.warnings,
    }
    _log("info", "lote procesado", execution=event.get("execution"), **out)
    return {"bucket": bucket, "key": key, "execution": event.get("execution"), **out}


def agent(event: dict, context: Any = None) -> dict:
    from vulnpipe.agent.providers import make_provider
    from vulnpipe.agent.runner import run_agent

    env, store, s3 = _env(event), _store(), _s3()
    at = _now(event)
    content = s3.get_object(Bucket=event["bucket"], Key=event["key"])["Body"].read()
    provider = make_provider(os.environ.get("LLM_PROVIDER", env.policy.policy.ai.provider))
    with _exclusive(store, s3, event) as ws:
        rules = RuleBook(ws.output("rules.json")).active(at.date())
        result = rebuild_result(content, env, store, received_at=at, rules=rules)
        log = run_agent(result, env, store, _ledger(ws, env), provider, at=at)
    errors = sum(1 for line in log if ": ERROR (" in line)
    _put_metrics({"AiErrors": errors, "AiTasks": len(log)})
    _log("info", "agente terminado", execution=event.get("execution"), suggestions=len(log), ai_errors=errors)
    return {**event, "ai_log": log[:50]}


def evidence(event: dict, context: Any = None) -> dict:
    from vulnpipe.outputs import write_outputs

    env, store, s3 = _env(event), _store(), _s3()
    now = _now(event)
    bucket = os.environ["EVIDENCE_BUCKET"]
    with _exclusive(store, s3, event) as ws:
        ledger = _ledger(ws, env)
        facts = {"Lote": event.get("batch_id"), "Cambios de estado": event.get("changes")}
        if event.get("agent_error"):
            facts["IA"] = "no disponible en esta ejecución; el pipeline siguió sin IA"
        _notify(
            store, ledger, ws, now=now, title=f"vulnpipe · lote {event.get('batch_id') or ''} procesado", facts=facts
        )
        write_outputs(ws, store, ledger, env, now=now)
        prefix = f"runs/{event.get('execution') or now.strftime('%Y%m%dT%H%M%S')}"
        keys = upload_outputs(s3, bucket, ws, [*OUTPUT_NAMES, "ledger.jsonl"], prefix)
    _log("info", "evidencia publicada", execution=event.get("execution"), keys=keys)
    return {**event, "evidence": [k for k in keys if k.startswith("runs/")]}


# --- fuera de la state machine -----------------------------------------------


def sweep(event: dict, context: Any = None) -> dict:
    from vulnpipe.outputs import write_outputs
    from vulnpipe.sweep import sweep as run_sweep

    env, store, s3 = _env(event), _store(), _s3()
    now = _now(event)
    bucket = os.environ["EVIDENCE_BUCKET"]
    with _exclusive(store, s3, event) as ws:
        ledger = _ledger(ws, env)
        events = run_sweep(
            store, policy=env.policy.policy, intel_provider=env.intel, inventory=env.inventory, ledger=ledger, now=now
        )
        kinds: dict[str, int] = {}
        for e in events:
            kinds[e.kind] = kinds.get(e.kind, 0) + 1
        facts = {"Eventos del barrido": ", ".join(f"{k} {n}" for k, n in sorted(kinds.items())) or "ninguno"}
        _notify(store, ledger, ws, now=now, title="vulnpipe · barrido diario", facts=facts)
        write_outputs(ws, store, ledger, env, now=now)
        upload_outputs(s3, bucket, ws, OUTPUT_NAMES, f"sweeps/{now:%Y%m%dT%H%M%S}")
    summary = [{"kind": e.kind, "group_id": e.group_id, "detail": e.detail} for e in events]
    _log("info", "barrido terminado", events=len(events))
    return {"events": summary}


def _approver(event: dict) -> str | None:
    """Nombre del aprobador según la identidad IAM que firmó la petición (nunca según el cuerpo).

    APPROVER_MAP = "prefijo_de_rol/sesion=nombre,..." (p. ej. "AWSReservedSSO_LabAdmin/sebasDevAccount=sebastian").
    El ARN firmado es arn:aws:sts::<cuenta>:assumed-role/<rol>/<sesión>. Se exige el ROL además de la
    sesión: el nombre de sesión lo elige quien asume un rol, así que por sí solo se puede suplantar;
    los roles de Identity Center (AWSReservedSSO_*) solo se obtienen iniciando sesión en Identity Center.
    """
    arn = (((event.get("requestContext") or {}).get("authorizer") or {}).get("iam") or {}).get("userArn") or ""
    parts = arn.split(":", 5)
    if len(parts) != 6 or not parts[5].startswith("assumed-role/"):
        return None
    try:
        _, role, session = parts[5].split("/", 2)
    except ValueError:
        return None
    for entry in filter(None, os.environ.get("APPROVER_MAP", "").split(",")):
        principal, _, name = entry.partition("=")
        role_prefix, _, wanted_session = principal.partition("/")
        if name and role.startswith(role_prefix) and session == wanted_session:
            return name
    return None


def _http(status: int, body: dict) -> dict:
    return {
        "statusCode": status,
        "headers": {"content-type": "application/json"},
        "body": json.dumps(body, ensure_ascii=False, default=str),
    }


def decision(event: dict, context: Any = None) -> dict:
    from pydantic import ValidationError

    from vulnpipe.decisions import HumanDecisionError, apply_human_decision
    from vulnpipe.models import HumanAction, HumanDecision

    by = _approver(event)
    if by is None:
        _log("warn", "decisión rechazada: identidad sin mapeo", requestContext=event.get("requestContext"))
        return _http(403, {"error": "la identidad IAM no está autorizada para decidir"})
    try:
        body = json.loads(event.get("body") or "{}")
        env, store, s3 = _env(), _store(), _s3()
        now = datetime.now(UTC)
        human = HumanDecision(
            group_id=body["group_id"],
            action=HumanAction(body["action"]),
            by=by,
            reason=body.get("reason", ""),
            until=datetime.fromisoformat(body["until"]).date() if body.get("until") else None,
            evidence=body.get("evidence"),
            owner=body.get("owner"),
            ts=now,
        )
        with _exclusive(store, s3, {"execution": f"decision-{by}"}) as ws:
            state = apply_human_decision(
                human,
                store,
                policy=env.policy.policy,
                inventory=env.inventory,
                ledger=_ledger(ws, env),
                repos_dir=env.repos_dir,
            )
    except (KeyError, ValueError, ValidationError, HumanDecisionError) as exc:
        return _http(400, {"error": str(exc).splitlines()[0]})
    _log("info", "decisión humana", group_id=state.group_id, by=by, action=human.action.value)
    return _http(200, {"group_id": state.group_id, "by": by, "status": state.vex_status.value})
