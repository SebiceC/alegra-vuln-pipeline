"""Estado persistente y ciclo de vida de cada grupo (G1).

Sin estado, el pipeline olvida todo en cada ejecución y nunca llega a "resuelto". Aquí se
guarda un `GroupState` por grupo y solo se permiten las transiciones VEX de la tabla
`ALLOWED`; cualquier otra lanza error (y en F4 quedará registrada en el ledger).

`SqliteStore` es la implementación local; en AWS (F7) habrá un `DynamoStore` con el mismo
contrato: clave (`group_id`) → documento (`GroupState`).
"""

from __future__ import annotations

import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Protocol

from vulnpipe.models import AutonomyLevel, Decision, GroupState, Transition, VexStatement, VexStatus

UI = VexStatus.UNDER_INVESTIGATION
NA = VexStatus.NOT_AFFECTED
AF = VexStatus.AFFECTED
FX = VexStatus.FIXED

# (desde, hacia) → actores permitidos. "human" = cualquier "human:<id>".
ALLOWED: dict[tuple[VexStatus | None, VexStatus], set[str]] = {
    (None, UI): {"pipeline"},
    (None, AF): {"pipeline"},
    (None, NA): {"pipeline"},
    (UI, AF): {"pipeline", "human"},
    (UI, NA): {"pipeline", "human"},
    (AF, NA): {"human"},  # una persona con evidencia corrige un affected (ADR-001, L3)
    (AF, FX): {"closure"},  # solo el verificador del re-escaneo cierra
    (FX, AF): {"pipeline"},  # regresión
    (NA, AF): {"pipeline"},  # reaparece en el SBOM
}


class InvalidTransition(ValueError):
    pass


def _actor_kind(actor: str) -> str:
    return "human" if actor.startswith("human:") else actor


def transition(state: GroupState, to: VexStatus, *, actor: str, reason: str, at: datetime) -> GroupState:
    allowed = ALLOWED.get((state.vex_status, to), set())
    if _actor_kind(actor) not in allowed:
        raise InvalidTransition(f"{state.group_id}: {state.vex_status.value} → {to.value} no permitido para {actor}")
    step = Transition(
        ts=at, actor=actor, from_status=state.vex_status, to_status=to, reason=reason, group_id=state.group_id
    )
    return state.model_copy(update={"vex_status": to, "history": [*state.history, step]})


class StateStore(Protocol):
    def get(self, group_id: str) -> GroupState | None: ...
    def put(self, state: GroupState) -> None: ...
    def all(self) -> list[GroupState]: ...
    def get_meta(self, key: str) -> str | None: ...
    def put_meta(self, key: str, value: str) -> None: ...


class SqliteStore:
    """Una tabla por grupo (group_id → GroupState en JSON) y una de metadatos. Sin ORM."""

    def __init__(self, path: str | Path = ":memory:") -> None:
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(str(path))
        self._db.execute("CREATE TABLE IF NOT EXISTS groups (group_id TEXT PRIMARY KEY, data TEXT NOT NULL)")
        self._db.execute("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")

    def get_meta(self, key: str) -> str | None:
        row = self._db.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return row[0] if row else None

    def put_meta(self, key: str, value: str) -> None:
        with self._db:
            self._db.execute(
                "INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, value),
            )

    def get(self, group_id: str) -> GroupState | None:
        row = self._db.execute("SELECT data FROM groups WHERE group_id = ?", (group_id,)).fetchone()
        return GroupState.model_validate_json(row[0]) if row else None

    def put(self, state: GroupState) -> None:
        with self._db:  # transacción: o se escribe entero o no se escribe
            self._db.execute(
                "INSERT INTO groups (group_id, data) VALUES (?, ?) "
                "ON CONFLICT(group_id) DO UPDATE SET data = excluded.data",
                (state.group_id, state.model_dump_json()),
            )

    def all(self) -> list[GroupState]:
        rows = self._db.execute("SELECT data FROM groups ORDER BY group_id").fetchall()
        return [GroupState.model_validate_json(r[0]) for r in rows]

    def close(self) -> None:
        self._db.close()


_LEVELS = [AutonomyLevel.L0, AutonomyLevel.L1, AutonomyLevel.L2, AutonomyLevel.L3]


def _decision_fields(decision: Decision) -> dict:
    """Lo que el estado guarda de la última decisión (para reevaluar y explicar)."""
    return {
        "cve": decision.cve,
        "package_name": decision.package_name,
        "epss": decision.epss,
        "lane": decision.lane,
        "owner": decision.owner,
        "finding_ids": decision.finding_ids,
        "exposed": decision.exposed,
        "ssvc_decision": decision.ssvc.decision,
        "ssvc_inputs": decision.ssvc.inputs,
        "ssvc_row": decision.ssvc.table_row,
        "human_required_reasons": decision.human_required_reasons,
        "rules_applied": decision.rules_applied,
        "last_decision": decision.model_dump(mode="json"),
    }


def _new_state(decision: Decision, at: datetime) -> GroupState:
    state = GroupState(
        group_id=decision.group_id,
        fingerprint=decision.fingerprint,
        vex_status=decision.vex.status,
        first_seen=at,
        last_seen=at,
        decided_at=at,
        due_dates=decision.due_dates,
        assets_open=list(decision.assets),
        images_affected=decision.images_affected,
        manipulation_suspected=decision.manipulation_suspected,
        verified_by=decision.vex.verified_by,
        vex_justification=decision.vex.justification,
        kev=decision.kev,
        autonomy_level=decision.autonomy_level,
        forensic_triage_required=decision.forensic_triage_required,
        **_decision_fields(decision),
    )
    step = Transition(
        ts=at, actor="pipeline", from_status=None, to_status=decision.vex.status,
        reason="hallazgo nuevo", group_id=decision.group_id,
    )  # fmt: skip
    if (None, decision.vex.status) not in ALLOWED:
        raise InvalidTransition(f"estado inicial no permitido: {decision.vex.status.value}")
    return state.model_copy(update={"history": [step]})


def _earliest(old: dict[str, datetime], new: dict[str, datetime]) -> dict[str, datetime]:
    """El reloj no se reinicia en cada escaneo: solo se acorta (p. ej. si el CVE entra a KEV)."""
    merged = dict(old)
    for key, value in new.items():
        merged[key] = min(merged[key], value) if key in merged else value
    return merged


def reconcile(decisions: list[Decision], store: StateStore) -> list[Decision]:
    """Decisión efectiva = la del lote, corregida con lo que el estado ya sabe del grupo.

    Un lote nuevo no puede: reiniciar el plazo, olvidar una sospecha de manipulación ni
    mostrar un estado distinto al registrado. Lo que se muestra o se tickea en F4 sale de aquí.
    """
    out: list[Decision] = []
    for decision in decisions:
        state = store.get(decision.group_id)
        if state is None:
            out.append(decision)
            continue
        update: dict = {"due_dates": _earliest(state.due_dates, decision.due_dates)}
        if state.manipulation_suspected and not decision.manipulation_suspected:
            update["manipulation_suspected"] = True
            update["autonomy_level"] = AutonomyLevel.L3
            update["human_required_reasons"] = ["manipulation_suspected", *decision.human_required_reasons]
        if state.vex_status is UI and state.manipulation_suspected and decision.vex.status is not UI:
            update["vex"] = VexStatement(
                status=UI,
                impact_statement="Sospecha de manipulación registrada: pendiente de revisión de seguridad",
            )
        out.append(decision.model_copy(update=update))
    return out


def apply_decisions(decisions: list[Decision], store: StateStore, *, at: datetime) -> list[Transition]:
    """Guarda las decisiones del lote. Idempotente: el mismo lote dos veces no duplica nada."""
    changes: list[Transition] = []
    for decision in decisions:
        state = store.get(decision.group_id)
        if state is None:
            state = _new_state(decision, at)
            changes.append(state.history[-1])
            store.put(state)
            continue

        update = {
            **_decision_fields(decision),
            "last_seen": max(state.last_seen, at),
            "due_dates": _earliest(state.due_dates, decision.due_dates),
            "assets_open": sorted(set(state.assets_open) | set(decision.assets) - set(state.assets_fixed)),
            "images_affected": decision.images_affected or state.images_affected,
            # Lo que sube el riesgo no se olvida: sospecha, KEV, forense y autonomía solo suben.
            "manipulation_suspected": state.manipulation_suspected or decision.manipulation_suspected,
            "kev": state.kev or decision.kev,
            "forensic_triage_required": state.forensic_triage_required or decision.forensic_triage_required,
            "autonomy_level": max(state.autonomy_level, decision.autonomy_level, key=_LEVELS.index),
        }
        # Lo que decidió una persona no lo pisa un lote nuevo (p. ej. el dueño asignado).
        if any(h.action.value == "assign_owner" for h in state.human_decisions):
            update["owner"] = state.owner
            update["human_required_reasons"] = [
                r for r in update["human_required_reasons"] if r != "no_owner_in_inventory"
            ]
        state = state.model_copy(update=update)

        if state.vex_status is FX:
            # Regresión: lo que estaba corregido vuelve a aparecer.
            state = transition(state, AF, actor="pipeline", reason="reaparece tras el cierre (regresión)", at=at)
            state = state.model_copy(
                update={
                    "reopen_count": state.reopen_count + 1,
                    "assets_open": sorted(set(decision.assets)),
                    "assets_fixed": [a for a in state.assets_fixed if a not in decision.assets],
                    "verified_by": None,
                }
            )
            changes.append(state.history[-1])
        elif state.vex_status is NA and decision.vex.status is AF:
            state = transition(state, AF, actor="pipeline", reason="el componente reaparece en el SBOM", at=at)
            changes.append(state.history[-1])
        elif state.vex_status is UI and decision.vex.status is AF and not state.manipulation_suspected:
            state = transition(state, AF, actor="pipeline", reason="presencia confirmada", at=at)
            changes.append(state.history[-1])
        store.put(state)
    return changes
