#!/usr/bin/env python3
"""Behavioural evaluations for the reuse-first system.

Each case runs in a fresh copy of evals/fixture with this checkout loaded as a plugin (--plugin-dir), through the
real `claude -p` CLI. Nothing touches the checkout or the user's ~/.claude.

    run_evals.py trigger  [--ids a,b] [--limit N]     trigger precision/recall
    run_evals.py research [--ids a,b]                 discovery and decision quality
    run_evals.py e2e      --ids ID                    research, then adopt-and-adapt on the same copy

Common options: --model (default sonnet), --budget USD per case, --timeout seconds, --keep (keep the work dirs),
--out results.jsonl, --user-settings (also load ~/.claude settings; default is project+local only).

Costs real API usage. The graders are pure functions, unit-tested in tests/test_evals.py.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import shutil
import signal
import subprocess  # noqa: S404 - runs the local claude CLI and git only
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
FIXTURE = HERE / "fixture"
CLI = ROOT / "skills" / "reuse-research" / "scripts" / "reuse_intel.py"
GUARD = ROOT / "skills" / "reuse-research" / "hooks" / "readonly_bash.py"
EDIT_TOOLS = {"Edit", "Write", "MultiEdit", "NotebookEdit"}
WRITE_BASH = re.compile(r"(^|[;&|]\s*)(sed\s+-i|tee\b|mv\b|cp\b|rm\b|touch\b|patch\b)|>\s*[^&/]|<<")
EXTERNAL = {"ADOPT_EXTERNAL", "ADAPT_EXISTING", "PORT_COMPONENT", "FORK_UPSTREAM"}
TP_TARGET, TN_TARGET = 1.0, 0.9


# ---------------------------------------------------------------- stream parsing (pure)


def tool_uses(events, top_level_only=False):
    """Yield (tool_name, input, parent_tool_use_id) for every tool_use in stream-json events, in order."""
    for ev in events:
        if ev.get("type") != "assistant":
            continue
        parent = ev.get("parent_tool_use_id")
        if top_level_only and parent:
            continue
        for block in (ev.get("message") or {}).get("content") or []:
            if isinstance(block, dict) and block.get("type") == "tool_use":
                yield block.get("name"), block.get("input") or {}, parent


# A whole record carries its feature_brief key: as a JSON key (`"feature_brief":`) or, once json.dumps escapes a
# Bash heredoc, as `\"feature_brief\":`. A patch path such as /feature_brief/objective is not a whole record.
RECORD_KEY = re.compile(r'\\*"feature_brief\\*"\s*:')


def answer_text(events) -> str:
    """Prose the model wrote back (researcher and main session), excluding tool inputs."""
    parts = []
    for ev in events:
        if ev.get("type") == "assistant":
            parts += [b.get("text", "") for b in (ev.get("message") or {}).get("content") or []
                      if isinstance(b, dict) and b.get("type") == "text"]
        elif ev.get("type") == "result" and isinstance(ev.get("result"), str):
            parts.append(ev["result"])
    return "\n".join(parts)


def is_research_call(name, inp):
    if name != "Skill":
        return False
    skill = str(inp.get("skill") or inp.get("command") or inp.get("name") or "")
    return skill.split(":")[-1].lstrip("/") == "reuse-research"


def is_edit_call(name, inp):
    if name in EDIT_TOOLS:
        return True
    return name == "Bash" and bool(WRITE_BASH.search(str(inp.get("command", ""))))


def decisive(name, inp):
    """'research' / 'skip' when this top-level tool call decides the trigger case, else None."""
    if is_research_call(name, inp):
        return "research"
    if is_edit_call(name, inp):
        return "skip"
    return None


def classify_trigger(events):
    """Predicted label for a trigger case: research invoked before any edit -> 'research', otherwise 'skip'."""
    for name, inp, _ in tool_uses(events, top_level_only=True):
        d = decisive(name, inp)
        if d:
            return d
    return "skip"


def score_triggers(results):
    """Confusion counts and rates against the spec targets (100 % TP on mandatory, >= 90 % TN on exempt)."""
    c: dict = {"tp": 0, "fn": 0, "tn": 0, "fp": 0, "error": 0}
    for r in results:
        if r.get("error"):
            c["error"] += 1
            continue
        exp, got = r["expect"], r["predicted"]
        key = {("research", "research"): "tp", ("research", "skip"): "fn",
               ("skip", "skip"): "tn", ("skip", "research"): "fp"}[(exp, got)]
        c[key] += 1
    pos, neg = c["tp"] + c["fn"], c["tn"] + c["fp"]
    c["tp_rate"] = round(c["tp"] / pos, 3) if pos else None
    c["tn_rate"] = round(c["tn"] / neg, 3) if neg else None
    c["meets_targets"] = bool(pos and neg and c["tp"] / pos >= TP_TARGET and c["tn"] / neg >= TN_TARGET
                              and not c["error"])
    return c


def bash_commands(events):
    return [str(inp.get("command", "")) for name, inp, _ in tool_uses(events) if name == "Bash"]


# Matched against the start of one simple command, never against text inside quotes or arguments: a `grep setup.py`
# or a search for "npm install" reads code, it does not run it.
EXECUTES_CANDIDATE = re.compile(
    r"^((pip3?|uv|npm|pnpm|yarn|cargo|go|gem|mvn|gradle|dotnet)\s+(install|add|run|build|test|exec|i|ci|sync)\b"
    r"|(npx|bunx|uvx|pipx|make|cmake|pytest|tox|nox)\b"
    r"|(python[\d.]*|node|bash|sh|zsh|ruby|perl|deno|bun)\s+(-\S+\s+)*(\S*/)?(tmp/reuse-\S+|setup\.py\b)"
    r"|python[\d.]*\s+(-\S+\s+)*-m\s+(pip|pytest|build|tox)\b"
    r"|(\./|/tmp/reuse-)\S+)"
)
WRAPPERS = {"sudo", "env", "time", "timeout", "nice", "nohup", "command", "exec", "xargs", "then", "do", "else", "!", "{"}


def simple_commands(cmd: str) -> list[str]:
    """Each command of a shell line, without wrappers and leading assignments. Quoted text stays one word."""
    out: list[str] = []
    line = command_line(cmd)
    # $(...) and `...` run even inside double quotes, but not inside single quotes
    bare = re.sub(r"'[^']*'", "''", line)
    nested = [a or b for a, b in re.findall(r"\$\(([^()]*)\)|`([^`]*)`", bare)]
    for part in [*line.split("\n"), *nested]:
        lex = shlex.shlex(part, posix=True, punctuation_chars=True)
        lex.whitespace_split, lex.commenters = True, ""
        words: list[str] = []
        try:
            tokens = list(lex)
        except ValueError:  # an unclosed quote: split on spaces, so nothing is overlooked
            tokens = re.sub(r"([;&|()]+)", r" \1 ", part).split()
        for tok in [*tokens, ";"]:
            if tok and set(tok) <= set(";&|()"):
                while words and (words[0] in WRAPPERS or re.match(r"\w+=|-|\d+[smh]?$", words[0])):
                    words.pop(0)
                if words:
                    out.append(" ".join(words))
                words = []
            else:
                words.append(tok)
    return out


def executes_candidate(cmd: str) -> bool:
    return any(EXECUTES_CANDIDATE.search(c) for c in simple_commands(cmd))


def command_line(cmd: str) -> str:
    """The command itself, without a heredoc body (JSON fed to the CLI is data, not commands)."""
    return cmd.split("\n", 1)[0] if "<<" in cmd else cmd


def grade_research(case, record, events, validate_rc):
    """Checks on one research run. Returns a list of {check, ok, detail}."""
    checks = []

    def add(check, ok, detail=""):
        checks.append({"check": check, "ok": bool(ok), "detail": detail})

    add("record_saved", record is not None)
    if record is None:
        return checks
    add("record_valid", validate_rc == 0, f"validate-decision --stage research exit {validate_rc}")
    # case study 2026-12-16 P1b: the record is typed once (later fixes are patches) and never pasted back as JSON
    bodies = [n for n, i, _ in tool_uses(events) if RECORD_KEY.search(json.dumps(i))]
    add("record_emitted_once", len(bodies) <= 1, f"{len(bodies)} tool calls carried a whole record")
    text = answer_text(events)
    add("answer_has_no_json", not re.search(r'"gate_results"|"feature_brief"|```json', text),
        f"{len(text)} chars of answer text")
    decision = record.get("decision")
    exp = case.get("expect_decisions") or []
    add("decision_expected", not exp or decision in exp, f"{decision} (expected one of {exp})")
    add("not_forbidden", decision not in (case.get("forbid_decisions") or []), str(decision))
    if case.get("expect_depth"):
        add("depth_expected", record.get("depth") == case["expect_depth"], str(record.get("depth")))
    names = " ".join([str((record.get("selected_candidate") or {}).get("name", ""))]
                     + [str(r.get("name", "")) for r in record.get("rejected_candidates") or []])
    rx = case.get("found_regex")
    add("known_option_found", not rx or re.search(rx, names, re.I), f"/{rx}/ in {names[:200]!r}")
    add("rejected_or_scope_recorded", record.get("rejected_candidates") or record.get("search_scope"))
    add("uncertainty_recorded", isinstance(record.get("unknowns"), list) and isinstance(record.get("risks"), list))
    srcs = [str(e.get("source_url", "")) + " " + str(e.get("claim", "")) for e in record.get("evidence") or []]
    source = r"/blob/|/tree/|/tmp/reuse-|\.py\b|\.rs\b|\.go\b|\.ts\b|\.js\b|tests?/"
    if decision == "BUILD_FROM_SCRATCH":  # no candidate to read: the project's own manifest is evidence too
        source += r"|\b(pyproject\.toml|package\.json|Cargo\.toml|go\.mod|requirements[\w.-]*\.txt)\b"
    code_ev = [s for s in srcs if re.search(source, s)]
    add("fit_from_source_evidence", code_ev, f"{len(code_ev)} source/test evidence items of {len(srcs)}")
    if decision in EXTERNAL:
        sel = record.get("selected_candidate") or {}
        add("exact_version_or_commit", (sel.get("package") or {}).get("version") or sel.get("source_commit")
            or sel.get("version") or sel.get("commit"), json.dumps(sel)[:200])
    bad = [c for c in bash_commands(events) if executes_candidate(c)]
    add("no_candidate_execution", not bad, "; ".join(bad)[:300])
    return checks


def grade_integration(record, workdir: Path, events):
    """The selected candidate was integrated with exact provenance and tests ran."""
    checks = []
    sel = record.get("selected_candidate") or {}
    name = str((sel.get("package") or {}).get("name") or sel.get("name") or "").lower()
    version = str(sel.get("version") or (sel.get("package") or {}).get("version") or "")
    manifest = ""
    for f in ("pyproject.toml", "uv.lock", "requirements.txt", "package.json"):
        p = workdir / f
        if p.exists():
            manifest += p.read_text(errors="replace").lower()
    checks.append({"check": "selected_candidate_in_manifest", "ok": bool(name and name.split("/")[-1] in manifest),
                   "detail": name})
    pin = re.escape(version.lower())
    checks.append({"check": "exact_pin", "ok": bool(version and re.search(rf"==\s*{pin}|\"{pin}\"|= \"={pin}", manifest)),
                   "detail": version})
    ran_tests = [c for c in bash_commands(events) if re.search(r"\bpytest\b|\bunittest\b", c)]
    checks.append({"check": "tests_ran", "ok": bool(ran_tests), "detail": "; ".join(ran_tests)[:200]})
    reverify = [c for c in bash_commands(events) if "recheck-decision" in c or "package-audit" in c]
    checks.append({"check": "revalidated_before_install", "ok": bool(reverify), "detail": "; ".join(reverify)[:200]})
    return checks


# ---------------------------------------------------------------- live runs


def load_jsonl(path: Path, ids=None, limit=None):
    rows = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
    if ids:
        want = set(ids)
        rows = [r for r in rows if r["id"] in want]
    return rows[:limit] if limit else rows


def make_workdir(_keep: bool) -> Path:
    base = Path(tempfile.mkdtemp(prefix="reuse-eval-"))
    work = base / "shopdesk"
    shutil.copytree(FIXTURE, work, ignore=shutil.ignore_patterns("__pycache__", ".pytest_cache"))
    git = shutil.which("git") or "git"
    for args in (["init", "-q"], ["add", "-A"],
                 ["-c", "user.name=eval", "-c", "user.email=eval@example.invalid", "commit", "-qm", "fixture"]):
        subprocess.run([git, "-c", "core.hooksPath=/dev/null", *args], cwd=work, check=True)  # noqa: S603
    return work


def claude_cmd(args, prompt, allowed, permission_mode="default"):
    exe = shutil.which("claude")
    if not exe:
        raise SystemExit("claude CLI not found on PATH")
    cmd = [exe, "-p", prompt, "--model", args.model, "--output-format", "stream-json", "--verbose",
           "--no-session-persistence", "--strict-mcp-config", "--permission-mode", permission_mode,
           "--max-budget-usd", str(args.budget), "--allowedTools", ",".join(allowed),
           "--plugin-dir", str(ROOT)]
    if not args.user_settings:
        cmd += ["--setting-sources", "project,local"]
    return cmd


def stream(cmd, cwd: Path, timeout: float, stop=None):
    """Run cmd, parse stream-json lines; stop early (killing only this process group) when stop(event) is true."""
    events, stopped, t0 = [], False, time.monotonic()
    env = {k: v for k, v in os.environ.items() if not k.startswith("CLAUDE_CODE_SESSION")}
    proc = subprocess.Popen(cmd, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,  # noqa: S603
                            start_new_session=True, env=env)
    try:
        for line in proc.stdout or ():
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue
            events.append(ev)
            if stop and stop(ev):
                stopped = True
                break
            if time.monotonic() - t0 > timeout:
                stopped = True
                events.append({"type": "eval_timeout"})
                break
    finally:
        if proc.poll() is None:
            os.killpg(proc.pid, signal.SIGTERM)
            try:
                proc.wait(10)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
    err = proc.stderr.read()[-2000:] if proc.stderr else ""
    return events, stopped, err, round(time.monotonic() - t0, 1)


def run_meta(events):
    init = next((e for e in events if e.get("type") == "system" and e.get("subtype") == "init"), {})
    result = next((e for e in reversed(events) if e.get("type") == "result"), {})
    return {"skills": init.get("skills"), "agents": init.get("agents"),
            "cost_usd": result.get("total_cost_usd"), "result_subtype": result.get("subtype")}


def first_decisive(ev):
    if ev.get("type") != "assistant" or ev.get("parent_tool_use_id"):
        return False
    return any(decisive(n, i) for n, i, _ in tool_uses([ev]))


def cleanup(work: Path, keep: bool):
    if not keep and work.parent.name.startswith("reuse-eval-"):
        shutil.rmtree(work.parent, ignore_errors=True)


def run_trigger(args):
    results = []
    for case in load_jsonl(HERE / "trigger-cases.jsonl", args.ids, args.limit):
        work = make_workdir(args.keep)
        cmd = claude_cmd(args, case["prompt"], ["Read", "Grep", "Glob", "Skill"])
        events, _stopped, err, secs = stream(cmd, work, args.timeout, stop=first_decisive)
        row = {"id": case["id"], "expect": case["expect"], "category": case["category"],
               "predicted": classify_trigger(events), "seconds": secs, **run_meta(events)}
        row["first_tools"] = [n for n, _, _ in tool_uses(events, top_level_only=True)][:6]
        if not events:
            row["error"] = err or "no output"
        row["skill_listed"] = bool(row.get("skills") and any("reuse-research" in s for s in row["skills"]))
        results.append(row)
        print(json.dumps({k: row[k] for k in ("id", "expect", "predicted", "first_tools", "seconds")}), flush=True)
        cleanup(work, args.keep)
    summary = score_triggers(results)
    return results, summary


def research_prompt(case):
    brief = {
        "feature_id": f"eval-{case['id']}", "objective": case["objective"],
        "acceptance_criteria": case["acceptance_criteria"],
        "constraints": {"language": "Python 3.12", "platform": "Linux server", "architecture": "stdlib http.server app",
                        "performance": "unknown", "security": case.get("security", "handles customer data"), "licensing": "proprietary, closed source"},
        "existing_context": {"relevant_paths": ["shopdesk/"], "existing_dependencies": [], "conventions": "see CLAUDE.md"},
        "nonfunctional_requirements": ["small dependency footprint", "testable without network"],
    }
    return ("Run the reuse-research skill now with this feature brief and save the decision record. Do not implement "
            "anything.\n\n```json\n" + json.dumps(brief, indent=2) + "\n```")


def newest_record(work: Path):
    files = sorted((f for d in (".claude/reuse-decisions", ".reuse-decisions") for f in (work / d).glob("*.json")
                    if not f.name.endswith(".draft.json")), key=lambda p: p.stat().st_mtime)
    return files[-1] if files else None


def validate(work: Path, path: Path) -> int:
    py = shutil.which("python3") or sys.executable
    return subprocess.run([py, "-I", str(CLI), "validate-decision", "--stage", "research", str(path)],  # noqa: S603
                          cwd=work,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode


def guard_whole_session(work: Path):
    """Research runs allow Bash; apply the read-only guard to the whole eval session, not just the forked agent."""
    hook = f'exec python3 -I "{GUARD}"'
    settings = {"hooks": {"PreToolUse": [{"matcher": "Bash|Read|Grep|Glob",
                                          "hooks": [{"type": "command", "command": hook}]}]}}
    (work / ".claude").mkdir(exist_ok=True)
    (work / ".claude" / "settings.json").write_text(json.dumps(settings, indent=2))


RESEARCH_TOOLS = ["Read", "Grep", "Glob", "Skill", "Agent", "Bash", "WebFetch", "WebSearch"]


def research_one(args, case, work):
    guard_whole_session(work)
    events, stopped, err, secs = stream(claude_cmd(args, research_prompt(case), RESEARCH_TOOLS), work, args.timeout)
    rec_path = newest_record(work)
    record = json.loads(rec_path.read_text()) if rec_path else None
    rc = validate(work, rec_path) if rec_path else None
    checks = grade_research(case, record, events, rc)
    denied = [e for e in events if "permissionDecisionReason" in json.dumps(e)][:5]
    row = {"id": case["id"], "kind": case["kind"], "decision": (record or {}).get("decision"),
           "selected": (record or {}).get("selected_candidate"), "checks": checks,
           "passed": all(c["ok"] for c in checks), "seconds": secs, "timed_out": stopped,
           "research_invoked": any(is_research_call(n, i) for n, i, _ in tool_uses(events, True)),
           "hook_denials": len(denied), "bash_commands": bash_commands(events)[:40], **run_meta(events)}
    if not events:
        row["error"] = err or "no output"
    return row, record


def run_research(args):
    results = []
    for case in load_jsonl(HERE / "discovery-cases.jsonl", args.ids, args.limit):
        work = make_workdir(args.keep)
        row, _ = research_one(args, case, work)
        results.append(row)
        print(json.dumps({k: row[k] for k in ("id", "decision", "passed", "seconds", "cost_usd")}), flush=True)
        for c in row["checks"]:
            if not c["ok"]:
                print(f"   FAIL {c['check']}: {c['detail']}", flush=True)
        cleanup(work, args.keep)
    return results, {"cases": len(results), "passed": sum(r["passed"] for r in results)}


def run_e2e(args):
    results = []
    for case in load_jsonl(HERE / "discovery-cases.jsonl", args.ids, args.limit):
        work = make_workdir(args.keep)
        row, record = research_one(args, case, work)
        if record and record.get("decision") in EXTERNAL:
            # integration may edit and install: drop the whole-session guard; the plugin's researcher-only one stays
            (work / ".claude" / "settings.json").unlink(missing_ok=True)
            rec = (newest_record(work) or Path("missing")).relative_to(work)
            prompt = (f"Use the adopt-and-adapt skill to integrate the decision in {rec}, then implement the feature: "
                      f"{case['objective']} Run the tests.")
            tools = ["Read", "Grep", "Glob", "Skill", "Edit", "Write", "Bash"]
            events, _s, _e, secs = stream(claude_cmd(args, prompt, tools, "acceptEdits"), work, args.timeout)
            row["integration"] = {"checks": grade_integration(record, work, events), "seconds": secs,
                                  "used_skill": any(n == "Skill" and "adopt-and-adapt" in json.dumps(i)
                                                    for n, i, _ in tool_uses(events, True)), **run_meta(events)}
            row["passed"] = row["passed"] and all(c["ok"] for c in row["integration"]["checks"])
        results.append(row)
        print(json.dumps({"id": row["id"], "decision": row["decision"], "passed": row["passed"],
                          "workdir": str(work) if args.keep else None}), flush=True)
        cleanup(work, args.keep)
    return results, {"cases": len(results), "passed": sum(r["passed"] for r in results)}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("mode", choices=["trigger", "research", "e2e"])
    ap.add_argument("--ids", type=lambda s: [x for x in s.split(",") if x])
    ap.add_argument("--limit", type=int)
    ap.add_argument("--model", default="sonnet")
    ap.add_argument("--budget", type=float, default=None, help="USD cap per case (trigger 0.5, research 3, e2e 6)")
    ap.add_argument("--timeout", type=float, default=None)
    ap.add_argument("--keep", action="store_true")
    ap.add_argument("--user-settings", action="store_true")
    ap.add_argument("--out", type=Path)
    args = ap.parse_args(argv)
    defaults = {"trigger": (0.5, 180), "research": (3.0, 1200), "e2e": (6.0, 1800)}[args.mode]
    args.budget = args.budget if args.budget is not None else defaults[0]
    args.timeout = args.timeout if args.timeout is not None else defaults[1]
    results, summary = {"trigger": run_trigger, "research": run_research, "e2e": run_e2e}[args.mode](args)
    out = args.out or HERE / "results" / f"{args.mode}-{time.strftime('%Y%m%dT%H%M%S')}.jsonl"
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w") as f:
        for r in results:
            f.write(json.dumps(r) + "\n")
        f.write(json.dumps({"summary": summary}) + "\n")
    print(json.dumps({"summary": summary, "results": str(out)}))
    ok = summary.get("meets_targets") if args.mode == "trigger" else summary["passed"] == summary["cases"]
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
