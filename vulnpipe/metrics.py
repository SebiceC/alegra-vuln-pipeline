"""Métricas (G8): demostrar que se reacciona más rápido, con menos intervención y sin perder trazabilidad.

Se calculan desde el estado y el ledger (no se guardan aparte): siempre cuadran con la evidencia.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime

from pydantic import BaseModel

from vulnpipe.ledger import Ledger
from vulnpipe.models import GroupState, VexStatus
from vulnpipe.policy import Policy


class Metrics(BaseModel):
    generated_at: datetime
    findings_received: int
    groups: int
    noise_reduction: float  # 1 - grupos / hallazgos
    by_status: dict[str, int]
    open_by_ssvc: dict[str, int]
    open_overdue: int
    no_human_needed: int  # grupos que NO requieren a una persona (abiertos o cerrados)
    needing_human: int
    pct_no_human_needed: float
    human_reasons: dict[str, int]
    reopened: int
    time_to_fix_hours: dict[str, float]  # promedio por decisión SSVC
    rules_applied: int
    avg_processing_ms_per_finding: float
    manual_minutes_baseline: int
    estimated_hours_saved: float  # ESTIMACIÓN: supone manual_minutes_baseline de triage manual por hallazgo
    ledger_entries: int


def compute(states: list[GroupState], ledger: Ledger, policy: Policy, *, now: datetime) -> Metrics:
    entries = ledger.entries()
    received = sum(e.payload.get("accepted", 0) for e in entries if e.event == "batch_received")
    processing = [e.payload.get("processing_ms", 0.0) for e in entries if e.event == "batch_processed"]

    open_states = [s for s in states if s.is_open]
    human = [s for s in states if s.needs_human]
    reasons = Counter(r for s in states for r in s.human_required_reasons)

    ttf: dict[str, list[float]] = {}
    for s in states:
        fixed_at = next((t.ts for t in reversed(s.history) if t.to_status is VexStatus.FIXED), None)
        if fixed_at:
            ttf.setdefault(s.ssvc_decision.value, []).append((fixed_at - s.first_seen).total_seconds() / 3600)

    groups = len(states)
    manual = policy.manual_triage_minutes_per_finding
    machine_minutes = sum(processing) / 60000
    return Metrics(
        generated_at=now,
        findings_received=received,
        groups=groups,
        noise_reduction=round(1 - groups / received, 3) if received else 0.0,
        by_status=dict(Counter(s.vex_status.value for s in states)),
        open_by_ssvc=dict(Counter(s.ssvc_decision.value for s in open_states)),
        open_overdue=sum(1 for s in open_states if s.due_dates.get("fix") and s.due_dates["fix"] < now),
        no_human_needed=groups - len(human),
        needing_human=len(human),
        pct_no_human_needed=round((groups - len(human)) / groups, 3) if groups else 0.0,
        human_reasons=dict(reasons),
        reopened=sum(s.reopen_count for s in states),
        time_to_fix_hours={k: round(sum(v) / len(v), 1) for k, v in ttf.items()},
        rules_applied=sum(1 for e in entries if e.event == "rule_applied"),
        avg_processing_ms_per_finding=round(sum(processing) / received, 2) if received else 0.0,
        manual_minutes_baseline=manual,
        estimated_hours_saved=round((received * manual - machine_minutes) / 60, 1),
        ledger_entries=len(entries),
    )
