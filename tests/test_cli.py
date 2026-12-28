"""The commands an agent types, run through main() with recorded or made-up provider answers."""
import json
from pathlib import Path

import pytest
import reuse_intel
from lib import audits
from lib.decision import _todos
from lib.model import Result


@pytest.fixture
def project(tmp_path, monkeypatch):
    (tmp_path / ".git").mkdir()
    monkeypatch.chdir(tmp_path)
    return tmp_path


def facts(command, subject, **kw):
    res = Result(command, {"type": "package", "id": subject})
    res.facts.update(kw)
    return res


def test_results_keep_order_and_survive_one_failure(project, monkeypatch, capsys):
    def fake(http, policy, spec, tier):
        if spec == "npm:boom":
            raise RuntimeError("boom")
        return facts("package-lookup", spec)
    monkeypatch.setattr(audits, "check", fake)
    assert reuse_intel.main(["check", "npm:a", "npm:boom", "o/r", "--format", "json"]) == 0
    results = json.loads(capsys.readouterr().out)["results"]
    assert [r["subject"]["id"] for r in results] == ["npm:a", "npm:boom", "o/r"]
    assert results[1]["error"]["type"] == "runtime"


def test_short_text_is_the_default(project, monkeypatch, capsys):
    monkeypatch.setattr(audits, "check", lambda *a: facts("package-lookup", "npm:a"))
    assert reuse_intel.main(["check", "npm:a"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("npm:a") and "{" not in out


def test_errors_are_one_line_in_short_text(project, capsys):
    assert reuse_intel.main(["package-audit", "npm:lodash@^4"]) == 2
    got = capsys.readouterr()
    assert got.out.count("\n") == 1 and not got.err


@pytest.mark.parametrize("files,expected", [
    ([], ["github"]),
    (["package.json"], ["npm", "github"]),
    (["pyproject.toml", "setup.py", "Cargo.toml"], ["cargo", "pypi", "github"]),
])
def test_find_looks_where_the_project_lives(project, files, expected):
    for f in files:
        (project / f).touch()
    assert reuse_intel.project_ecosystems() == expected


def draft(*extra):
    return reuse_intel.main(["draft", "--feature-id", "retry", "--decision", "BUILD_FROM_SCRATCH", *extra])


def test_draft_lists_what_to_fill_in_and_patch_finishes_it(project, capsys):
    assert draft("--tier", "T1", "--depth", "quick") == 0
    out = json.loads(capsys.readouterr().out)
    path = Path(out["draft"])
    assert path == project / ".reuse-decisions" / "retry.draft.json"
    rec = json.loads(path.read_text())
    assert rec["depth"] == "quick" and set(out["fill_in"]) == set(_todos(rec))
    assert all(v.startswith("TODO") for v in out["fill_in"].values())

    change = project / "change.json"
    change.write_text(json.dumps([{"op": "replace", "path": p, "value": "done"} for p in out["fill_in"]]))
    code = reuse_intel.main(["patch-decision", str(path), str(change)])
    saved = json.loads(capsys.readouterr().out)
    assert code == 0, saved
    assert Path(saved["saved"]).name == "retry.json" and not path.exists()

    assert reuse_intel.main(["decisions", "retry"]) == 0
    assert "retry" in capsys.readouterr().out
    assert reuse_intel.main(["report", saved["saved"]]) == 0
    assert capsys.readouterr().out.startswith("# done")


def test_draft_does_not_replace_unfinished_work(project, capsys):
    assert draft() == 0
    capsys.readouterr()
    assert draft() == 2 and "--force" in capsys.readouterr().out
    assert draft("--force") == 0


def test_a_draft_cannot_be_saved_unfilled(project, capsys):
    assert draft() == 0
    path = json.loads(capsys.readouterr().out)["draft"]
    assert reuse_intel.main(["save-decision", path]) == 3
    assert "still to fill in" in capsys.readouterr().out


def test_quick_is_refused_for_risky_work(project, capsys):
    assert draft("--tier", "T3", "--depth", "quick") == 0
    out = json.loads(capsys.readouterr().out)
    change = project / "change.json"
    change.write_text(json.dumps([{"op": "replace", "path": p, "value": "done"} for p in out["fill_in"]]))
    assert reuse_intel.main(["patch-decision", out["draft"], str(change)]) == 3
    assert "quick" in capsys.readouterr().out


def test_external_draft_needs_a_candidate(project, capsys):
    assert reuse_intel.main(["draft", "--feature-id", "x", "--decision", "ADOPT_EXTERNAL"]) == 2


def test_existing_projects_keep_their_folder(project, capsys):
    (project / ".claude" / "reuse-decisions").mkdir(parents=True)
    assert draft() == 0
    assert "/.claude/reuse-decisions/" in json.loads(capsys.readouterr().out)["draft"].replace("\\", "/")


def test_report_reads_only_decision_records(project, capsys):
    (project / "other.json").write_text("{}")
    assert reuse_intel.main(["report", str(project / "other.json")]) == 2
