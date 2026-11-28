"""Orquestación de una ejecución: recepción → verificación → estado → cierre → evidencia.

Es el mismo núcleo que usarán las Lambdas en F7: la CLI y la nube solo cambian de dónde
leen el lote y dónde guardan el estado y el ledger.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from vulnpipe.closure import close_by_rescan
from vulnpipe.enrich import MockProvider
from vulnpipe.guard import DEFAULT_GUARD_PATTERNS, GuardPatterns, load_patterns
from vulnpipe.ingest import IngestResult, ingest_bytes
from vulnpipe.ledger import Ledger
from vulnpipe.loaders import load_inventory, load_threat_intel
from vulnpipe.models import Decision, Inventory, Rule, Transition
from vulnpipe.policy import DEFAULT_POLICY_PATH, LoadedPolicy, load_policy
from vulnpipe.rules import apply_rules
from vulnpipe.state import SqliteStore, StateStore, apply_decisions, reconcile
from vulnpipe.verify import verify

DATA_DIR = Path(__file__).resolve().parent.parent / "data"


@dataclass
class Env:
    """Configuración y datos de referencia de una ejecución."""

    policy: LoadedPolicy
    patterns: GuardPatterns
    inventory: Inventory
    intel: MockProvider
    repos_dir: Path = DATA_DIR / "repos"


def load_env(
    *,
    policy: Path = DEFAULT_POLICY_PATH,
    patterns: Path = DEFAULT_GUARD_PATTERNS,
    inventory: Path = DATA_DIR / "inventory.json",
    intel: Path = DATA_DIR / "mock_threat_intel.json",
    intel_updates: list[Path] | None = None,
) -> Env:
    feeds = [load_threat_intel(p) for p in intel_updates or []]
    return Env(
        policy=load_policy(policy),
        patterns=load_patterns(patterns),
        inventory=load_inventory(inventory),
        intel=MockProvider(load_threat_intel(intel), *feeds),
    )


@dataclass
class Workspace:
    """Carpeta de trabajo: estado, ledger y salidas de la ejecución."""

    root: Path

    @property
    def state_db(self) -> Path:
        return self.root / "state.db"

    @property
    def ledger(self) -> Path:
        return self.root / "ledger.jsonl"

    def output(self, name: str) -> Path:
        return self.root / name

    def open(self, env: Env) -> tuple[SqliteStore, Ledger]:
        self.root.mkdir(parents=True, exist_ok=True)
        return SqliteStore(self.state_db), Ledger(self.ledger, policy_version=env.policy.version)


@dataclass
class RunResult:
    ingest: IngestResult
    decisions: list[Decision]  # efectivas (conciliadas con el estado)
    changes: list[Transition] = field(default_factory=list)
    processing_ms: float = 0.0


def _decision_summary(d: Decision) -> dict:
    inputs = d.ssvc.inputs
    return {
        "findings": d.finding_ids,
        "ssvc": d.ssvc.decision.value,
        "row": d.ssvc.table_row,
        "inputs": [
            inputs.exploitation.value,
            inputs.automatable.value,
            inputs.technical_impact.value,
            d.ssvc.mission_wellbeing.value,
        ],
        "vex": d.vex.status.value,
        "autonomy": d.autonomy_level.value,
        "human_reasons": d.human_required_reasons,
        "due_fix": d.due_dates["fix"].isoformat(),
        "deadline_basis": d.deadline_basis,
        "owner": d.owner,
        "kev": d.kev,
        "epss": d.epss,
    }


def run_batch(
    content: bytes,
    env: Env,
    store: StateStore,
    ledger: Ledger,
    *,
    received_at: datetime | None = None,
    rules: list[Rule] | None = None,
) -> RunResult:
    started = time.perf_counter()
    policy = env.policy.policy
    result = ingest_bytes(content, policy=policy, patterns=env.patterns, received_at=received_at)
    at = result.received_at

    ledger.append(
        "batch_received",
        ts=at,
        payload={
            "batch_id": result.batch_id,
            "format": result.format,
            "sha256": result.batch_sha256,
            "scanned_at": result.scanned_at.isoformat() if result.scanned_at else None,
            "total_records": result.total_records,
            "accepted": len(result.findings),
            "rejected": len(result.rejected),
            "warnings": result.warnings,
        },
    )
    for item in result.rejected:
        ledger.append("finding_rejected", ts=at, payload=item.model_dump())
    for finding in result.suspected:
        flagged = {u.field: u.flags for u in finding.untrusted if u.flags}
        ledger.append("manipulation_flagged", ts=at, payload={"finding_id": finding.id, "flags": flagged})

    decisions = verify(result, inventory=env.inventory, intel_provider=env.intel, policy=policy)
    if rules:
        # Reglas aprendidas y aprobadas por una persona (G5b). Solo suben o enrutan.
        decisions, applied = apply_rules(decisions, rules)
        for group_id, rule_id in applied:
            ledger.append("rule_applied", ts=at, group_id=group_id, payload={"rule": rule_id})
    effective = reconcile(decisions, store)
    changes = apply_decisions(decisions, store, at=at)
    changes += close_by_rescan(result, decisions, store, env.inventory, at=at)

    for d in effective:
        ledger.append("decision_made", ts=at, group_id=d.group_id, payload=_decision_summary(d))
    for c in changes:
        ledger.append(
            "state_transition",
            ts=at,
            actor=c.actor,
            group_id=c.group_id,
            payload={
                "from": c.from_status.value if c.from_status else None,
                "to": c.to_status.value,
                "reason": c.reason,
            },
        )

    # Heartbeat por fuente (RA-5): el barrido avisa si una fuente deja de reportar.
    for source in {f.source for f in result.findings}:
        store.put_meta(f"source:{source}", at.isoformat())

    elapsed_ms = (time.perf_counter() - started) * 1000
    ledger.append(
        "batch_processed",
        ts=at,
        payload={
            "batch_id": result.batch_id,
            "groups": len(effective),
            "processing_ms": round(elapsed_ms, 1),
        },
    )
    return RunResult(ingest=result, decisions=effective, changes=changes, processing_ms=elapsed_ms)


def rebuild_result(
    content: bytes,
    env: Env,
    store: StateStore,
    *,
    received_at: datetime,
    rules: list[Rule] | None = None,
) -> RunResult:
    """Reconstruye el RunResult de un lote YA procesado, sin escribir estado ni ledger.

    En la nube, la recepción y el agente son pasos distintos de Step Functions: el agente
    vuelve a derivar las decisiones del mismo lote (el núcleo es determinista) en vez de
    recibirlas serializadas en el evento, que tiene un límite de 256 KB.
    """
    policy = env.policy.policy
    result = ingest_bytes(content, policy=policy, patterns=env.patterns, received_at=received_at)
    decisions = verify(result, inventory=env.inventory, intel_provider=env.intel, policy=policy)
    if rules:
        decisions, _ = apply_rules(decisions, rules)
    return RunResult(ingest=result, decisions=reconcile(decisions, store))
