"""Salidas de una carpeta de trabajo, regeneradas desde el estado y el ledger tras cada comando.

report.md · vex.json (OpenVEX) · tickets.json · decisions.json · metrics.json
"""

from __future__ import annotations

import json
from datetime import datetime

from vulnpipe import metrics as metrics_mod
from vulnpipe import openvex, report
from vulnpipe.ledger import Ledger
from vulnpipe.pipeline import Env, Workspace
from vulnpipe.state import StateStore
from vulnpipe.tickets import FileSink, build_tickets


def write_outputs(ws: Workspace, store: StateStore, ledger: Ledger, env: Env, *, now: datetime) -> list[str]:
    states = store.all()
    metrics = metrics_mod.compute(states, ledger, env.policy.policy, now=now)

    def dump(name: str, data) -> None:
        ws.output(name).write_text(json.dumps(data, ensure_ascii=False, indent=2, default=str), encoding="utf-8")

    ws.output("report.md").write_text(
        report.render(states, metrics, now=now, title="vulnpipe · estado del tratamiento de vulnerabilidades"),
        encoding="utf-8",
    )
    dump(
        "vex.json",
        openvex.build_document(states, now=now, document_id=f"urn:vulnpipe:vex:{now:%Y%m%dT%H%M%S}"),
    )
    dump("decisions.json", [s.model_dump(mode="json") for s in states])
    dump("metrics.json", metrics.model_dump(mode="json"))
    from vulnpipe import runbooks

    book = runbooks.RunbookBook(ws.output("runbooks.json"))
    ws.output("runbooks.md").write_text(runbooks.render(book), encoding="utf-8")
    log = FileSink(ws.output("tickets.json")).sync(build_tickets(states, now, book))
    return ["report.md", "vex.json", "tickets.json", "decisions.json", "metrics.json", "runbooks.md", *log]
