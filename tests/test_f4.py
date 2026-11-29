"""F4: ledger, decisiones humanas, barrido, salidas, tickets e issues de GitHub."""

import json
from datetime import UTC, date, datetime

import pytest

from vulnpipe.decisions import HumanDecisionError, apply_human_decision
from vulnpipe.ledger import Ledger, verify_ledger
from vulnpipe.models import HumanAction, HumanDecision, VexStatus
from vulnpipe.openvex import build_document
from vulnpipe.pipeline import Workspace, load_env, run_batch
from vulnpipe.sweep import sweep
from vulnpipe.tickets import GitHubIssuesSink, build_tickets, md_escape

W1 = datetime(2026, 11, 27, 9, tzinfo=UTC)
W2 = datetime(2026, 12, 4, 9, tzinfo=UTC)


@pytest.fixture
def env(data_dir):
    return load_env(intel_updates=[data_dir / "mock_threat_intel_update.json"])


@pytest.fixture
def env_no_update():
    return load_env()


@pytest.fixture
def workspace(tmp_path, env_no_update, data_dir):
    ws = Workspace(tmp_path / "ws")
    store, ledger = ws.open(env_no_update)
    run_batch((data_dir / "sample_vulns.json").read_bytes(), env_no_update, store, ledger, received_at=W1)
    yield ws, store, ledger
    store.close()


def _group(store, finding_id):
    return next(s for s in store.all() if finding_id in s.finding_ids)


def _decide(store, ledger, env, group_id, action, by="sebastian", **kw):
    hd = HumanDecision(group_id=group_id, action=HumanAction(action), by=by, ts=kw.pop("ts", W1), **kw)
    return apply_human_decision(
        hd, store, policy=env.policy.policy, inventory=env.inventory, ledger=ledger, repos_dir=env.repos_dir
    )


class TestLedger:
    def test_chain_is_valid_after_a_run(self, workspace):
        ws, _, _ = workspace
        check = verify_ledger(ws.ledger)
        assert check.ok and check.count > 10

    def test_every_entry_carries_the_policy_version(self, workspace, env_no_update):
        _, _, ledger = workspace
        assert {e.policy_version for e in ledger.entries()} == {env_no_update.policy.version}

    @pytest.mark.parametrize("tamper", ["edit", "delete", "swap"])
    def test_tampering_is_detected(self, workspace, tamper):
        ws, _, _ = workspace
        lines = ws.ledger.read_text(encoding="utf-8").splitlines()
        if tamper == "edit":
            lines[3] = lines[3].replace('"pipeline"', '"human:mallory"')
        elif tamper == "delete":
            del lines[2]
        else:
            lines[2], lines[3] = lines[3], lines[2]
        ws.ledger.write_text("\n".join(lines) + "\n", encoding="utf-8")
        check = verify_ledger(ws.ledger)
        assert not check.ok and check.broken_at in (2, 3)

    def test_ledger_resumes_the_chain(self, tmp_path):
        path = tmp_path / "l.jsonl"
        Ledger(path).append("a", ts=W1)
        Ledger(path).append("b", ts=W1)
        assert verify_ledger(path).ok


class TestHumanDecisions:
    def test_manipulation_case_only_for_security(self, workspace, env_no_update):
        _, store, ledger = workspace
        gid = _group(store, "vuln-003").group_id
        with pytest.raises(HumanDecisionError, match="equipo de seguridad"):
            _decide(store, ledger, env_no_update, gid, "approve", by="maria")
        state = _decide(store, ledger, env_no_update, gid, "approve")
        assert state.vex_status is VexStatus.AFFECTED and not state.manipulation_suspected
        events = [e.event for e in ledger.entries()]
        assert "human_decision_rejected" in events and "human_decision" in events

    def test_l1_group_cannot_be_approved(self, workspace, env_no_update):
        _, store, ledger = workspace
        with pytest.raises(HumanDecisionError, match="L1"):
            _decide(store, ledger, env_no_update, _group(store, "vuln-010").group_id, "approve")

    def test_risk_acceptance_is_capped(self, workspace, env_no_update):
        _, store, ledger = workspace
        gid = _group(store, "vuln-006").group_id
        with pytest.raises(HumanDecisionError, match="90 días"):
            _decide(store, ledger, env_no_update, gid, "accept_risk", reason="x", until=date(2027, 12, 31))
        state = _decide(store, ledger, env_no_update, gid, "accept_risk", reason="retiro", until=date(2027, 2, 1))
        assert state.accepted_until == date(2027, 2, 1) and state.vex_status is VexStatus.AFFECTED

    def test_not_affected_evidence_is_verified(self, workspace, env_no_update):
        _, store, ledger = workspace
        gid = _group(store, "vuln-001").group_id  # xml-fastparse SÍ está en el SBOM de billing-api
        with pytest.raises(HumanDecisionError, match="SÍ contiene"):
            _decide(store, ledger, env_no_update, gid, "confirm_not_affected", evidence="sbom:billing-api")
        with pytest.raises(HumanDecisionError, match="no existe"):
            _decide(store, ledger, env_no_update, gid, "confirm_not_affected", evidence="code:../../etc/passwd")
        state = _decide(
            store,
            ledger,
            env_no_update,
            gid,
            "confirm_not_affected",
            evidence="code:billing-api/src/routes/invoices.js",
        )
        assert state.vex_status is VexStatus.NOT_AFFECTED
        assert state.vex_justification.value == "vulnerable_code_not_in_execute_path"


class TestSweep:
    def test_kev_reassessment_escalates_vuln_003(self, tmp_path, env, data_dir):
        ws = Workspace(tmp_path / "ws")
        store, ledger = ws.open(env)
        # Semana 1 sin la actualización: el CVE de vuln-003 aún no estaba en KEV.
        base = load_env()
        run_batch((data_dir / "sample_vulns.json").read_bytes(), base, store, ledger, received_at=W1)
        gid = _group(store, "vuln-003").group_id
        _decide(store, ledger, base, gid, "approve")  # seguridad revisó la manipulación

        events = sweep(
            store, policy=env.policy.policy, intel_provider=env.intel, inventory=env.inventory, ledger=ledger,
            now=datetime(2026, 12, 8, 9, tzinfo=UTC),
        )  # fmt: skip
        state = store.get(gid)
        assert state.ssvc_decision.value == "act" and state.ssvc_row == 36
        assert state.forensic_triage_required and state.autonomy_level.value == "L3"
        assert state.approved_by is None  # razón nueva → decisión nueva
        assert state.ssvc_inputs.exploitation.value == "active"

        from vulnpipe.metrics import compute
        from vulnpipe.report import render

        report = render(store.all(), compute(store.all(), ledger, env.policy.policy, now=W2), now=W2, title="t")
        assert "active/yes/total/essential → **Critical** (Act) (fila 36)" in report
        assert any(e.kind == "kev_added" and e.group_id == gid for e in events)
        store.close()

    def test_risk_acceptance_counts_as_a_decision_and_expires(self, workspace, env_no_update):
        _, store, ledger = workspace
        gid = _group(store, "vuln-006").group_id
        _decide(store, ledger, env_no_update, gid, "accept_risk", reason="retiro", until=date(2026, 12, 1))
        policy, intel, inv = env_no_update.policy.policy, env_no_update.intel, env_no_update.inventory

        events = sweep(store, policy=policy, intel_provider=intel, inventory=inv, ledger=ledger, now=W2)
        kinds = {e.kind for e in events if e.group_id == gid}
        assert "approval_escalated" not in kinds
        assert "risk_acceptance_expired" in kinds
        assert store.get(gid).accepted_until is None

    def test_heartbeat(self, workspace, env_no_update):
        _, store, ledger = workspace
        p, i, inv = env_no_update.policy.policy, env_no_update.intel, env_no_update.inventory
        events = sweep(store, policy=p, intel_provider=i, inventory=inv, ledger=ledger, now=W2)
        kinds = {(e.kind, e.detail.split()[0]) for e in events if e.group_id is None}
        assert ("source_never_reported", "aws-securityhub") in kinds
        assert ("source_silent", "dependency-scanner") in kinds


class TestOutputs:
    def test_openvex_document(self, workspace):
        _, store, _ = workspace
        doc = build_document(store.all(), now=W1, document_id="urn:test")
        assert doc["@context"] == "https://openvex.dev/ns/v0.2.0"
        by_vuln = {s["vulnerability"]["name"]: s for s in doc["statements"]}
        assert by_vuln["CVE-2026-29877"]["status"] == "not_affected"
        assert by_vuln["CVE-2026-29877"]["justification"] == "component_not_present"
        assert all("action_statement" in s for s in doc["statements"] if s["status"] == "affected")
        assert by_vuln["CVE-2026-30412"]["status"] == "under_investigation"

    def test_tickets_include_incident_for_forensic(self, workspace):
        _, store, _ = workspace
        tickets = build_tickets(store.all())
        incidents = [t for t in tickets if t.kind == "incident"]
        assert [t.group_id for t in incidents] == [_group(store, "vuln-008").group_id]
        assert all(t.state == "closed" for t in tickets if t.group_id == _group(store, "vuln-002").group_id)

    def test_ticket_shows_priority_and_triage_at_a_glance(self, workspace):
        _, store, _ = workspace
        g = _group(store, "vuln-008")
        ticket = next(t for t in build_tickets(store.all()) if t.group_id == g.group_id and t.kind == "remediation")
        assert ticket.title.startswith("[CRITICAL") and "KEV" in ticket.title and "jwt-lite" in ticket.title
        assert "\\" not in ticket.title  # el título es texto plano: sin escapes de markdown visibles
        assert "Authentication bypass" not in ticket.title  # nunca texto libre del escáner en el título
        assert "Por qué esta prioridad" in ticket.body and "Tabla 9 de CISA, fila" in ticket.body
        assert "kev" in ticket.labels

    def test_markdown_escaping(self):
        evil = "[click](http://evil.example) @admin <img src=x> `code`"
        out = md_escape(evil)
        assert "@admin" not in out and "http://" not in out
        assert "\\[" in out and "\\<" in out and "\\`" in out


class FakeGitHub:
    def __init__(self):
        self.issues, self.calls = {}, []

    def request(self, method, path, body=None):
        self.calls.append((method, path))
        if method == "GET":
            page = int(path.rsplit("page=", 1)[1])
            return list(self.issues.values()) if page == 1 else []
        if method == "POST":
            number = len(self.issues) + 1
            self.issues[number] = {"number": number, **body}
            return self.issues[number]
        number = int(path.rsplit("/", 1)[1])
        self.issues[number].update(body)
        return self.issues[number]


def test_github_sink_creates_then_updates_without_duplicates(workspace):
    _, store, _ = workspace
    gh = FakeGitHub()
    sink = GitHubIssuesSink(gh, "owner/repo")
    first = sink.sync(build_tickets(store.all()))
    created = len(gh.issues)
    second = sink.sync(build_tickets(store.all()))
    assert created == len(gh.issues)  # no duplica
    assert all(line.startswith("creado") for line in first)
    assert all(line.startswith("actualizado") for line in second)
    # Los grupos cerrados (not_affected) no crean issues nuevos.
    assert not any("vuln-002" in issue["body"] for issue in gh.issues.values())


def test_cli_full_demo(tmp_path, data_dir, capsys):
    from vulnpipe.cli import main

    out = str(tmp_path / "demo")
    assert main(["run", str(data_dir / "sample_vulns.json"), "--out", out, "--at", "2026-11-27T09:00:00Z"]) == 0
    gid_001 = next(s["group_id"] for s in json.loads((tmp_path / "demo/decisions.json").read_text("utf-8"))
                   if "vuln-001" in s["finding_ids"])  # fmt: skip
    assert main(["decide", gid_001, "approve", "--by", "sebastian", "--out", out, "--at", "2026-11-27T10:00:00Z"]) == 0
    assert main(["run", str(data_dir / "rescan_semana2.json"), "--out", out, "--at", "2026-12-04T09:00:00Z"]) == 0
    assert main(["sweep", "--now", "2026-12-08T09:00:00Z", "--out", out,
                 "--intel-update", str(data_dir / "mock_threat_intel_update.json")]) == 0  # fmt: skip
    assert main(["verify-ledger", "--out", out]) == 0
    assert main(["explain", gid_001, "--out", out]) == 0
    text = capsys.readouterr().out
    assert "affected → fixed" in text and "kev_added" in text and "ledger íntegro" in text

    report = (tmp_path / "demo/report.md").read_text(encoding="utf-8")
    assert "## Decisiones" in report and "fila 36" in report
    for name in ("vex.json", "tickets.json", "metrics.json"):
        assert (tmp_path / "demo" / name).exists()
