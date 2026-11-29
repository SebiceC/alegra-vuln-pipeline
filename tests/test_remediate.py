"""PR de corrección automático para los casos Low/Medium de código (remediate.py)."""

import base64
import contextlib
import io
import json
import shutil
from pathlib import Path

import pytest

from vulnpipe.cli import main
from vulnpipe.remediate import (
    GitHubPullRequests,
    change_type,
    eligibility,
    ensure_auto_merge,
    open_fix_prs,
    plan_fix,
    record_merges,
)
from vulnpipe.runbooks import RunbookBook, render
from vulnpipe.state import SqliteStore

DATA = Path(__file__).resolve().parents[1] / "data"
REGISTRY = json.loads((DATA / "registry" / "versions.json").read_text(encoding="utf-8"))
# Manifiesto de referencia: los tests no dependen del contenido actual de data/repos, que un PR
# de corrección (abierto por el propio pipeline en este repo de demo) puede haber cambiado.
MARKETING = {"name": "marketing-landing", "dependencies": {"slug-maker": "^1.2.0", "deep-merge-lite": "2.1.0"}}


@pytest.fixture(scope="module")
def repos(tmp_path_factory):
    root = tmp_path_factory.mktemp("repos")
    shutil.copytree(DATA / "repos", root, dirs_exist_ok=True)
    (root / "marketing-landing" / "package.json").write_text(json.dumps(MARKETING), encoding="utf-8")
    return root


def _cli(args):
    with contextlib.redirect_stdout(io.StringIO()):
        return main(args)


@pytest.fixture(scope="module")
def states(tmp_path_factory):
    out = tmp_path_factory.mktemp("remediate")
    o = ["--out", str(out), "--llm", "none"]
    _cli(["run", str(DATA / "sample_vulns.json"), *o, "--at", "2026-11-27T09:00:00Z"])
    _cli(["decide", "G-b070b7d0", "assign_owner", "--owner", "web-marketing", "--by", "sebastian",
          "--out", str(out), "--at", "2026-11-27T10:00:00Z"])  # fmt: skip
    _cli(["run", str(DATA / "rescan_semana2.json"), *o, "--at", "2026-12-04T09:00:00Z"])
    _cli(["run", str(DATA / "rescan_semana3.json"), *o, "--at", "2026-12-11T09:00:00Z"])
    store = SqliteStore(out / "state.db")
    result = {s.group_id: s for s in store.all()}
    store.close()
    return result


def test_only_low_medium_code_cases_with_verified_fix_qualify(states):
    eligible = {gid for gid, s in states.items() if eligibility(s, REGISTRY) is None}
    assert eligible == {"G-b070b7d0", "G-e9f2d9a3"}  # slug-maker y deep-merge-lite (marketing-landing)
    assert eligibility(states["G-6827362e"], REGISTRY) is not None  # glibc: imagen sin uso → decide una persona
    assert eligibility(states["G-1a2496ff"], REGISTRY) is not None  # High: requiere aprobación
    assert eligibility(states["G-3df0b950"], REGISTRY) is not None  # kernel: reinicio de flota


def test_plan_changes_only_the_manifest_version(states, repos):
    plan = plan_fix(states["G-e9f2d9a3"], repos)
    assert plan.manifest == "data/repos/marketing-landing/package.json"
    new = json.loads(plan.new_content)
    assert new["dependencies"]["deep-merge-lite"] == "2.1.1"
    assert new["dependencies"]["slug-maker"] == "^1.2.0"  # lo demás no se toca
    assert (
        plan.branch.startswith("vulnpipe/fix-")
        and "Cambio estándar preaprobado" in plan.body
        and plan.change == "patch"
    )

    slug = plan_fix(states["G-b070b7d0"], repos)
    assert json.loads(slug.new_content)["dependencies"]["slug-maker"] == "^1.2.1"  # conserva el prefijo ^


class FakeGitHub:
    def __init__(self):
        self.calls, self.prs, self.files, self.auto = [], [], {}, []

    def request(self, method, path, body=None):
        self.calls.append((method, path))
        if method == "GET" and "/pulls?" in path:
            branch = path.split(":", 1)[1]
            return [p for p in self.prs if p["head"] == branch and not p.get("merged")]
        if method == "GET" and "/pulls/" in path:
            return self.prs[int(path.rsplit("/", 1)[-1]) - 1]
        if method == "GET" and "/git/ref/heads/" in path:
            return {"object": {"sha": "base-sha"}}
        if method == "POST" and path.endswith("/git/refs"):
            return {"ref": body["ref"]}
        if method == "GET" and "/contents/" in path:
            return {"sha": "file-sha"}
        if method == "PUT" and "/contents/" in path:
            self.files[path] = base64.b64decode(body["content"]).decode()
            return {}
        if method == "POST" and path.endswith("/pulls"):
            n = len(self.prs) + 1
            pr = {"head": body["head"], "html_url": f"https://github.com/o/r/pull/{n}", "node_id": f"PR_{n}",
                  "merged": False, "auto_merge": None}  # fmt: skip
            self.prs.append(pr)
            return pr
        if method == "POST" and path == "/graphql":
            n = int(body["variables"]["id"].split("_")[1])
            self.prs[n - 1]["auto_merge"] = {"merge_method": "SQUASH"}
            self.auto.append(n)
            return {"data": {}}
        raise AssertionError((method, path))

    def merge_all(self):
        """Simula que el CI pasó y GitHub fusionó los PR con auto-merge."""
        for pr in self.prs:
            if pr["auto_merge"]:
                pr.update(merged=True, merged_at="2026-12-11T10:00:00Z")


def test_semver_change_type():
    assert change_type("1.2.0", "1.2.1") == "patch"
    assert change_type("1.2.0", "1.3.0") == "minor"
    assert change_type("1.2.0", "2.0.0") == "major"
    assert change_type("3.0.15-1", "3.0.17-1") == "patch"
    assert change_type("1.2.0", "1.2.0") is None and change_type("abc", "1.0.0") is None


def test_opens_prs_and_is_idempotent(states, repos):
    gh = FakeGitHub()
    prs = GitHubPullRequests(gh, "o/r")
    first = open_fix_prs(list(states.values()), prs, repos_dir=repos, registry=REGISTRY)
    assert sorted(r.state.group_id for r in first if r.created) == ["G-b070b7d0", "G-e9f2d9a3"]
    assert all(r.state.fix_pr for r in first) and not any(r.auto_merge for r in first)  # sin rama protegida
    assert not gh.auto
    assert not any(m == "PUT" and "billing-api" in p for m, p in gh.calls)  # nunca toca otros repos
    second = open_fix_prs(list(states.values()), prs, repos_dir=repos, registry=REGISTRY)
    assert [r.created for r in second] == [False, False] and len(gh.prs) == 2
    assert all(eligibility(r.state, REGISTRY) is not None for r in first)


def test_standard_change_merges_and_becomes_a_runbook(states, repos, tmp_path):
    gh = FakeGitHub()
    prs = GitHubPullRequests(gh, "o/r")
    results = open_fix_prs(list(states.values()), prs, repos_dir=repos, registry=REGISTRY, auto_merge=True)
    assert all(r.auto_merge for r in results) and sorted(gh.auto) == [1, 2]  # ambos son parches semver
    book = RunbookBook(tmp_path / "runbooks.json")
    updated = [r.state for r in results]
    assert record_merges(updated, prs, book, ecosystems={}) == []  # aún no se fusionan: no hay runbook
    gh.merge_all()  # el CI pasó y GitHub fusionó
    new = record_merges(updated, prs, book, ecosystems={"slug-maker": "npm"})
    assert sorted(r.package for r in new) == ["deep-merge-lite", "slug-maker"]
    rb = next(r for r in new if r.package == "slug-maker")
    assert (rb.from_version, rb.to_version, rb.change, rb.merged_automatically) == ("1.2.0", "1.2.1", "patch", True)
    assert rb.ecosystem == "npm" and "Confirmar con el re-escaneo" in rb.steps[-1]
    book.save()
    assert record_merges(updated, prs, RunbookBook(tmp_path / "runbooks.json"), ecosystems={}) == []  # no duplica
    # Cuando el re-escaneo cierra el caso, el runbook queda confirmado.
    book = RunbookBook(tmp_path / "runbooks.json")
    assert [r.id for r in book.confirm(rb.cases[0])] == [rb.id]
    assert "confirmado por re-escaneo" in render(book)


def test_issue_shows_the_runbook_for_the_same_package(states, tmp_path):
    from datetime import datetime

    from vulnpipe.runbooks import Runbook
    from vulnpipe.tickets import build_tickets

    book = RunbookBook(tmp_path / "rb.json")
    book.add(Runbook(id="RB-slug-maker-1.2.1", package="slug-maker", from_version="1.2.0", to_version="1.2.1",
                     change="patch", cases=["G-b070b7d0"], validated_by="CI", pr="https://github.com/o/r/pull/1",
                     merged_at=datetime(2026, 12, 11), merged_automatically=True))  # fmt: skip
    ticket = next(t for t in build_tickets(list(states.values()), runbooks=book) if t.group_id == "G-b070b7d0")
    assert "Runbook RB-slug-maker-1.2.1" in ticket.body and "ya funcionó" in ticket.body


def test_auto_merge_is_enabled_later_on_an_already_open_pr(states, repos):
    """Regresión real (2026-11-29): el PR se abrió sin auto-merge (rama sin proteger); al habilitarlo,
    la corrida siguiente debe activarlo aunque el caso ya tenga `fix_pr` guardado."""
    gh = FakeGitHub()
    prs = GitHubPullRequests(gh, "o/r")
    first = open_fix_prs(list(states.values()), prs, repos_dir=repos, registry=REGISTRY, auto_merge=False)
    saved = [r.state for r in first]  # el estado ya guarda fix_pr
    for pr in gh.prs:
        pr["state"] = "open"
    assert open_fix_prs(saved, prs, repos_dir=repos, registry=REGISTRY, auto_merge=True) == []  # ya no califican
    assert sorted(ensure_auto_merge(saved, prs)) == sorted(r.url for r in first)  # pero el auto-merge se activa
    assert ensure_auto_merge(saved, prs) == []  # idempotente
