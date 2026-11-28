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

OUTPUT_NAMES = ["report.md", "vex.json", "tickets.json", "decisions.json", "metrics.json"]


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
    _log("info", "agente terminado", execution=event.get("execution"), suggestions=len(log))
    return {**event, "ai_log": log[:50]}


def evidence(event: dict, context: Any = None) -> dict:
    from vulnpipe.outputs import write_outputs

    env, store, s3 = _env(event), _store(), _s3()
    now = _now(event)
    bucket = os.environ["EVIDENCE_BUCKET"]
    with _exclusive(store, s3, event) as ws:
        write_outputs(ws, store, _ledger(ws, env), env, now=now)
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
