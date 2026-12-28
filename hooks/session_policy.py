"""SessionStart hook: adds the reuse-first policy (policy/reuse-first.md) to the session's context, plus one line
when the project already has saved decisions. It reads local files only.

Set REUSE_FIRST_POLICY=off to skip it, for example when the same text is already in your CLAUDE.md.
Never fails the session: on any error it prints nothing and exits 0.
"""

import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
POLICY = ROOT / "policy" / "reuse-first.md"
SCRIPTS = ROOT / "skills" / "reuse-research" / "scripts"


def saved_decisions() -> str:
    try:
        sys.path.insert(0, str(SCRIPTS))
        from lib import policy, records
        from lib.model import now_iso
        conf, _ = policy.load_policy()
        line = records.session_line(policy.report_dir(conf), now_iso(), conf["output"].get("recheck_after_days") or 90)
        return f"\n\n{line} Command: python3 -I \"{SCRIPTS / 'reuse_intel.py'}\" decisions WORDS" if line else ""
    except Exception:  # noqa: BLE001 - the policy text matters more than this line
        return ""


def main() -> int:
    if os.environ.get("REUSE_FIRST_POLICY", "").strip().lower() in {"off", "0", "false", "no"}:
        return 0
    try:
        text = POLICY.read_text(encoding="utf-8").strip()
    except OSError:
        return 0
    out = {"hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": text + saved_decisions()}}
    sys.stdout.write(json.dumps(out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
