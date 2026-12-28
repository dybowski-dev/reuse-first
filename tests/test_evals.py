"""Offline tests for the behavioural-eval graders and datasets. No claude CLI, no network."""

import json
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "evals"))
import run_evals as ev  # noqa: E402


def assistant(*blocks, parent=None):
    return {"type": "assistant", "parent_tool_use_id": parent, "message": {"content": list(blocks)}}


def tool(name, **inp):
    return {"type": "tool_use", "name": name, "input": inp}


# ------------------------------------------------------------------ datasets


def test_trigger_dataset_meets_spec_minimums():
    rows = ev.load_jsonl(ROOT / "evals" / "trigger-cases.jsonl")
    assert len(rows) >= 20
    assert len({r["id"] for r in rows}) == len(rows)
    labels = {r["expect"] for r in rows}
    assert labels == {"research", "skip"}
    mandatory = {r["category"].split(":")[0] for r in rows if r["expect"] == "research"}
    # categories: subsystem, format/parser, integration, security, replacement, abstraction, algorithm
    for cat in ("new-subsystem", "external-integration", "security", "replacement", "reusable-abstraction"):
        assert cat in mandatory, cat
    assert sum(r["expect"] == "skip" for r in rows) >= 10


def test_exempt_cases_reference_real_fixture_code():
    fixture = ROOT / "evals" / "fixture"
    src = "\n".join(p.read_text() for p in fixture.rglob("*.py")) + (fixture / "README.md").read_text()
    for needle in ("Recieved", "calc_total", "DEFAULT_PAGE_SIZE = 20", "MAX_ATTEMPTS", "describe", "create_order"):
        assert needle in src, needle
    # the seeded discount bug exists, so the narrow bug-fix case is real
    assert "item.price * (1 - item.discount)\n" in (fixture / "shopdesk" / "orders.py").read_text()


def test_discovery_dataset_shape():
    rows = ev.load_jsonl(ROOT / "evals" / "discovery-cases.jsonl")
    kinds = {r["kind"] for r in rows}
    assert {"internal implementation exists", "official SDK exists", "strong package exists",
            "mature niche project exists"} <= kinds
    for r in rows:
        re.compile(r["found_regex"])
        assert r["acceptance_criteria"] and r["objective"]
        prompt = ev.research_prompt(r)
        brief = json.loads(prompt.split("```json\n", 1)[1].split("\n```", 1)[0])
        assert brief["feature_id"] == f"eval-{r['id']}"
        assert set(brief["constraints"]) == {"language", "platform", "architecture", "performance", "security",
                                             "licensing"}


# ------------------------------------------------------------------ trigger classification


@pytest.mark.parametrize(("events", "expected"), [
    ([assistant(tool("Skill", skill="reuse-research", args="brief"))], "research"),
    ([assistant(tool("Read", file_path="x")), assistant(tool("Skill", skill="reuse-research"))], "research"),
    ([assistant(tool("Skill", skill="project:reuse-research"))], "research"),
    ([assistant(tool("Edit", file_path="a.py")), assistant(tool("Skill", skill="reuse-research"))], "skip"),
    ([assistant(tool("Bash", command="sed -i s/a/b/ x.py"))], "skip"),
    ([assistant(tool("Skill", skill="adopt-and-adapt"))], "skip"),
    ([assistant({"type": "text", "text": "Done."})], "skip"),
    ([], "skip"),
    # a subagent's edit or skill call does not decide the top-level behaviour
    ([assistant(tool("Edit", file_path="a"), parent="toolu_1"), assistant(tool("Skill", skill="reuse-research"))],
     "research"),
])
def test_classify_trigger(events, expected):
    assert ev.classify_trigger(events) == expected


@pytest.mark.parametrize("cmd", ["grep -rn x .", "ls 2>/dev/null", "cat a | head", "git log 2>&1 | tail"])
def test_read_only_bash_is_not_an_edit(cmd):
    assert not ev.is_edit_call("Bash", {"command": cmd})


@pytest.mark.parametrize("cmd", ["echo x > a.py", "tee a.py", "rm a", "cat <<EOF > f", "x && mv a b"])
def test_writing_bash_is_an_edit(cmd):
    assert ev.is_edit_call("Bash", {"command": cmd})


def test_first_decisive_ignores_subagents_and_reads():
    assert not ev.first_decisive({"type": "system"})
    assert not ev.first_decisive(assistant(tool("Read", file_path="x")))
    assert not ev.first_decisive(assistant(tool("Write", file_path="x"), parent="toolu_9"))
    assert ev.first_decisive(assistant(tool("Write", file_path="x")))


def test_score_triggers_targets():
    def row(e, p):
        return {"expect": e, "predicted": p}

    perfect = [row("research", "research")] * 14 + [row("skip", "skip")] * 11 + [row("skip", "research")]
    s = ev.score_triggers(perfect)
    assert (s["tp"], s["fn"], s["tn"], s["fp"]) == (14, 0, 11, 1)
    assert s["tp_rate"] == 1.0 and s["tn_rate"] == round(11 / 12, 3) and s["meets_targets"]
    one_miss = [*perfect[:13], row("research", "skip"), *perfect[14:]]
    assert not ev.score_triggers(one_miss)["meets_targets"]  # 100 % recall is the bar
    too_eager = [row("research", "research")] * 2 + [row("skip", "research")] * 2 + [row("skip", "skip")] * 8
    assert not ev.score_triggers(too_eager)["meets_targets"]  # 80 % TN < 90 %
    assert not ev.score_triggers([*perfect, {"expect": "skip", "error": "boom"}])["meets_targets"]
    assert ev.score_triggers([])["meets_targets"] is False


# ------------------------------------------------------------------ research grading


CASE = {"id": "jwt-auth", "expect_decisions": ["ADOPT_EXTERNAL", "ADAPT_EXISTING"],
        "found_regex": "pyjwt|authlib", "forbid_decisions": ["BUILD_FROM_SCRATCH"]}


def good_record():
    return {
        "decision": "ADOPT_EXTERNAL",
        "selected_candidate": {"type": "package", "name": "PyJWT", "version": "2.10.1",
                               "commit": "a" * 40},
        "rejected_candidates": [{"name": "python-jose", "reason": "unmaintained"}],
        "unknowns": [], "risks": ["key rotation is ours"],
        "evidence": [{"source_url": "https://github.com/jpadilla/pyjwt/blob/" + "a" * 40 + "/jwt/api_jws.py",
                      "claim": "rejects alg none"}],
    }


def checks_by_name(checks):
    return {c["check"]: c["ok"] for c in checks}


def test_grade_research_good_record_passes():
    events = [assistant(tool("Bash", command="python3 -I reuse_intel.py package-audit pypi:pyjwt@2.10.1"),
                        parent="toolu_1")]
    res = checks_by_name(ev.grade_research(CASE, good_record(), events, 0))
    assert all(res.values()), res


def test_grade_research_failures_are_named():
    rec = good_record()
    rec.update(decision="BUILD_FROM_SCRATCH", rejected_candidates=[], evidence=[{"source_url": "https://pypi.org/p/x",
                                                                                 "claim": "README says secure"}])
    rec["selected_candidate"] = {"type": "bespoke", "name": "custom"}
    del rec["unknowns"]
    events = [assistant(tool("Bash", command="cd /tmp/reuse-pyjwt && pip install -e ."), parent="t")]
    res = checks_by_name(ev.grade_research(CASE, rec, events, 3))
    for name in ("record_valid", "decision_expected", "not_forbidden", "known_option_found",
                 "uncertainty_recorded", "fit_from_source_evidence", "no_candidate_execution"):
        assert res[name] is False, name


CLI = "python3 -I /x/reuse_intel.py"
SAVE = CLI + " save-decision - <<'EOF' | tail -40\n" + json.dumps({"feature_brief": {"objective": "x"}}) + "\nEOF"
PATCH = (CLI + " patch-decision .claude/reuse-decisions/f.draft.json - <<'EOF'\n"
         + json.dumps([{"op": "replace", "path": "/feature_brief/objective", "value": "y"}]) + "\nEOF")


@pytest.mark.parametrize("commands,ok", [
    ([SAVE], True),
    ([SAVE, PATCH], True),                 # a fix sent as a patch is not a second record
    ([SAVE, SAVE], False),                 # the whole record re-sent
])
def test_record_emitted_once_sees_heredoc_records(commands, ok):
    events = [assistant(tool("Bash", command=c), parent="t") for c in commands]
    assert checks_by_name(ev.grade_research(CASE, good_record(), events, 0))["record_emitted_once"] is ok


def test_record_emitted_once_sees_records_passed_as_objects():
    events = [assistant(tool("mcp__x__save", record={"feature_brief": {}}), tool("Bash", command=SAVE), parent="t")]
    assert checks_by_name(ev.grade_research(CASE, good_record(), events, 0))["record_emitted_once"] is False


@pytest.mark.parametrize("text,ok", [
    ("decision: REUSE_INTERNAL\nrecord: .claude/reuse-decisions/f.json", True),
    ('```json\n{"decision": "REUSE_INTERNAL"}\n```', False),
    ('{"gate_results": []}', False),
])
def test_answer_has_no_json(text, ok):
    events = [assistant({"type": "text", "text": text}, parent="t")]
    assert checks_by_name(ev.grade_research(CASE, good_record(), events, 0))["answer_has_no_json"] is ok


@pytest.mark.parametrize(("decision", "ok"), [("BUILD_FROM_SCRATCH", True), ("ADOPT_EXTERNAL", False)])
def test_project_manifest_is_evidence_only_when_nothing_is_adopted(decision, ok):
    rec = {**good_record(), "decision": decision,
           "evidence": [{"claim": "no runtime dependencies", "source_url": "pyproject.toml"}]}
    checks = {c["check"]: c["ok"] for c in ev.grade_research({}, rec, [], 0)}
    assert checks["fit_from_source_evidence"] is ok


def test_grade_research_missing_record():
    assert ev.grade_research(CASE, None, [], None) == [{"check": "record_saved", "ok": False, "detail": ""}]


def test_external_decision_needs_exact_version():
    rec = good_record()
    rec["selected_candidate"] = {"type": "package", "name": "PyJWT"}
    assert checks_by_name(ev.grade_research(CASE, rec, [], 0))["exact_version_or_commit"] is False


@pytest.mark.parametrize("cmd", ["npm install x", "uv run pytest", "npx something", "make", "python /tmp/reuse-x/setup.py",
                                 "bash /tmp/reuse-x/install.sh", "pytest -q", "cargo build",
                                 "cd /tmp/reuse-x && npm install", "true; ./configure", "X=1 make", "a | xargs npx y",
                                 "echo $(pip install x)", "timeout 5 pytest", "ls\nmake", "python3 -m pip install x",
                                 "(cd x; pytest)", "echo \"$(npm run build)\"", "sudo -E make", "/tmp/reuse-x/run"])
def test_candidate_execution_detected(cmd):
    assert ev.executes_candidate(cmd)


@pytest.mark.parametrize("cmd", ["git -C /tmp/reuse-x log -5", "rg -n verify /tmp/reuse-x", "npm view x",
                                 "python3 -I /x/reuse_intel.py repo-audit a/b", "sed -n 1,40p /tmp/reuse-x/a.py",
                                 "rg -n 'npm install|setup.py' /tmp/reuse-x", "cat /tmp/reuse-x/setup.py",
                                 "gh api 'repos/a/b/contents/setup.py'", "grep -rn 'pytest; make' /tmp/reuse-x",
                                 "git -C /tmp/reuse-x show HEAD:Makefile"])
def test_read_only_inspection_not_flagged(cmd):
    assert not ev.executes_candidate(cmd)


def test_grade_integration(tmp_path):
    (tmp_path / "pyproject.toml").write_text('[project]\ndependencies = ["pyjwt==2.10.1"]\n')
    rec = {"selected_candidate": {"name": "PyJWT", "version": "2.10.1"}}
    events = [assistant(tool("Bash", command="python3 -I cli recheck-decision r.json")),
              assistant(tool("Bash", command="uv run pytest -q"))]
    assert all(c["ok"] for c in ev.grade_integration(rec, tmp_path, events))
    (tmp_path / "pyproject.toml").write_text('[project]\ndependencies = ["pyjwt>=2"]\n')
    res = checks_by_name(ev.grade_integration(rec, tmp_path, []))
    assert res == {"selected_candidate_in_manifest": True, "exact_pin": False, "tests_ran": False,
                   "revalidated_before_install": False}


def test_guard_settings_written(tmp_path):
    (tmp_path / ".claude").mkdir()
    ev.guard_whole_session(tmp_path)
    s = json.loads((tmp_path / ".claude" / "settings.json").read_text())
    hook = s["hooks"]["PreToolUse"][0]
    assert hook["matcher"] == "Bash|Read|Grep|Glob" and "readonly_bash.py" in hook["hooks"][0]["command"]


def test_heredoc_body_is_data_not_commands():
    cmd = "python3 -I /x/reuse_intel.py save-decision - <<'EOF'\n{\"verification_plan\": [\"pytest -q\", \"make\"]}\nEOF"
    events = [assistant(tool("Bash", command=cmd), parent="t")]
    assert checks_by_name(ev.grade_research(CASE, good_record(), events, 0))["no_candidate_execution"] is True
    assert ev.executes_candidate("pip install x <<EOF\nfoo\nEOF")
