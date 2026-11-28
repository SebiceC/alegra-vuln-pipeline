"""Cierre por re-escaneo (G2): solo se cierra lo que el escaneo revisó y ya no encontró.

Se evalúa activo por activo. Un grupo pasa a `fixed` cuando todos sus activos afectados
están corregidos, con la evidencia del lote (hash) como `verified_by`. Un activo fuera del
alcance del lote no se toca: la ausencia de un hallazgo solo prueba algo si se miró.
"""

from __future__ import annotations

from datetime import datetime

from vulnpipe import inventory as inv
from vulnpipe.ingest import IngestResult
from vulnpipe.models import Decision, Inventory, Transition, VexStatus
from vulnpipe.state import StateStore, transition

OPEN = (VexStatus.AFFECTED, VexStatus.UNDER_INVESTIGATION)


def close_by_rescan(
    result: IngestResult,
    decisions: list[Decision],
    store: StateStore,
    inventory: Inventory,
    *,
    at: datetime,
) -> list[Transition]:
    present = {d.group_id: set(d.assets) for d in decisions}
    changes: list[Transition] = []

    for state in store.all():
        if state.vex_status not in OPEN:
            continue
        still_affected = present.get(state.group_id, set())
        newly_fixed = [
            asset
            for asset in state.assets_open
            if asset not in still_affected and inv.in_scope(asset, result.scope, inventory)
        ]
        if not newly_fixed:
            continue

        open_assets = [a for a in state.assets_open if a not in newly_fixed]
        state = state.model_copy(
            update={"assets_open": open_assets, "assets_fixed": sorted({*state.assets_fixed, *newly_fixed})}
        )
        evidence = f"rescan:{result.batch_sha256[:12]}"
        if open_assets:
            changes.append(
                Transition(
                    ts=at,
                    actor="closure",
                    from_status=state.vex_status,
                    to_status=state.vex_status,
                    reason=(
                        f"corregido en {', '.join(newly_fixed)}; sigue abierto en {', '.join(open_assets)}"
                    ),
                    group_id=state.group_id,
                )
            )
        elif state.vex_status is VexStatus.AFFECTED:
            state = transition(
                state, VexStatus.FIXED, actor="closure", reason=f"{evidence}: ya no aparece", at=at
            )
            state = state.model_copy(update={"verified_by": evidence})
            changes.append(state.history[-1])
        # under_investigation no se cierra sola: la sospecha la levanta una persona.
        store.put(state)
    return changes
