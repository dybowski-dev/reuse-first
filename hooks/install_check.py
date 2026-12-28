"""PreToolUse hook: checks named packages before a command installs or runs them (npm, pnpm, yarn, bun, pip, pipx, uv,
poetry, cargo, and npx, pnpm dlx, bunx, uvx).

It asks you first when a package does not exist, is reported malicious, has a vulnerability that attackers are known to
use, or looks like a misspelling of a popular package and is hardly used. Otherwise it says nothing. If a lookup fails,
the install goes on and the agent is told what was not checked. Names that may come from a private registry are not
looked up at all.

Only Claude Code can show the question. In other agents a missing, malicious or exploited package is blocked and a
look-alike gives a warning.

Set REUSE_FIRST_INSTALL_CHECK=off to switch it off. Protocol: JSON on stdin, decision on stdout, always exit 0.
"""

from __future__ import annotations

import json
import os
import sys
import threading
import time

HERE = os.path.dirname(os.path.realpath(__file__))
DEADLINE = 8.0       # seconds for all lookups together; hooks.json allows 20 for the whole hook
TIMEOUT = 5.0        # seconds for one request
MAX_PACKAGES = 25
MAX_NOTES = 6
OFF = {"off", "0", "false", "no"}


def can_ask(event: dict) -> bool:
    """Claude Code shows a question for "ask". Codex (its events have a turn_id) would run the command instead."""
    return bool(os.environ.get("CLAUDE_CODE_ENTRYPOINT")) and "turn_id" not in event


def examine(command: str, cwd: str, make_http, deadline: float = DEADLINE) -> tuple:
    """(findings, notes) for one shell command."""
    from installs import commands, registries
    notes: list = []
    todo: dict = {}
    for inst in commands.find(command, cwd):
        source = registries.Source(inst)
        notes += [f"{what}: {why}" for what, why in inst.unchecked]
        for package in inst.packages:
            if package.run and package.ecosystem == "npm" and registries.available_locally(package.name, inst.folders):
                continue
            reason = source.reason(package.name)
            if reason:
                notes.append(f"{package.name}: {reason}")
            else:
                todo.setdefault((package.ecosystem, package.name, package.spec), (package, source.logged_in))
    jobs = list(todo.values())
    notes += [f"{p.name}: too many packages in one command" for p, _ in jobs[MAX_PACKAGES:]]
    jobs = jobs[:MAX_PACKAGES]
    if not jobs:
        return [], notes
    from installs import lookup
    http = make_http()
    results: list = [None] * len(jobs)

    def work(i):
        try:
            results[i] = lookup.check(http, *jobs[i])
        except Exception as exc:  # noqa: BLE001 - an unexpected answer must not stop the install
            results[i] = (None, [f"{jobs[i][0].name}: the check failed ({type(exc).__name__})"])

    threads = [threading.Thread(target=work, args=(i,), daemon=True) for i in range(len(jobs))]
    end = time.monotonic() + deadline
    for t in threads:
        t.start()
    for t in threads:
        t.join(max(0.0, end - time.monotonic()))
    findings = []
    for (package, _), result in zip(jobs, list(results)):
        if result is None:
            notes.append(f"{package.name}: no answer within {deadline:g} seconds")
            continue
        findings += [result[0]] if result[0] else []
        notes += result[1]
    return findings, notes


def answer(findings: list, notes: list, ask: bool) -> dict | None:
    """The hook's JSON answer, or None to stay silent."""
    notes = list(dict.fromkeys(notes))
    note = ""
    if notes:
        more = f"; and {len(notes) - MAX_NOTES} more" if len(notes) > MAX_NOTES else ""
        note = "reuse-first install check, not checked: " + "; ".join(notes[:MAX_NOTES]) + more + "."
    out: dict = {"hookEventName": "PreToolUse"}
    serious = [f for f in findings if ask or f.kind != "lookalike"]
    if serious:
        out["permissionDecision"] = "ask" if ask else "deny"
        out["permissionDecisionReason"] = "reuse-first install check: " + " ".join(f.text for f in findings)
        if not ask:
            out["permissionDecisionReason"] += " Check the name with the user before trying again."
    elif findings:
        note = " ".join(["reuse-first install check: " + " ".join(f.text for f in findings), note]).strip()
    if note:
        out["additionalContext"] = note
    return {"hookSpecificOutput": out} if len(out) > 1 else None


def main() -> int:
    if os.environ.get("REUSE_FIRST_INSTALL_CHECK", "").strip().lower() in OFF:
        return 0
    try:
        event = json.loads(sys.stdin.buffer.read().decode("utf-8", "replace"))
        command = (event.get("tool_input") or {}).get("command")
        if not isinstance(command, str):
            return 0
        sys.path.insert(0, HERE)
        from installs import commands
        if not commands.MENTIONS.search(command):
            return 0
        sys.path.insert(0, os.path.join(HERE, "..", "skills", "reuse-research", "scripts"))

        def make_http():
            from lib.http import Http
            return Http(timeout=TIMEOUT, retries=0)

        findings, notes = examine(command, event.get("cwd") or os.getcwd(), make_http)
        out = answer(findings, notes, can_ask(event))
    except Exception as exc:  # noqa: BLE001 - a broken check must never block the user's work
        out = answer([], [f"this command (the check failed: {type(exc).__name__})"], False)
    if out:
        sys.stdout.write(json.dumps(out))
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    code = main()
    sys.stdout.flush()
    os._exit(code)  # do not wait for lookups that are still running
