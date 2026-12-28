# Changes

## 2.0.0

First public release.

**New**

- `find` searches npm, PyPI, crates.io, Go, Maven, NuGet, RubyGems and GitHub.
- `check` audits any mix of packages and GitHub projects in one go, and suggests close names when one doesn't exist.
- `draft` starts a decision record from the audit, `decisions` lists and searches saved ones, `report` turns one into a page.
- Small needs get a quick check in the conversation. Only the others start the research agent.
- A session starts with a note about saved decisions, if there are any.
- Before the agent installs a package it names, the package is looked up. Claude Code asks you if it is missing, reported as
  malicious, being exploited, or a hardly used look-alike of a popular one. `REUSE_FIRST_INSTALL_CHECK=off` switches this off.
- `install.py` for Claude Code, Codex, Copilot CLI, Antigravity, Cursor and OpenCode.

**Changed**

- Answers are short text by default. `--format json` still gives everything.
- Audits ask their sources side by side: `requests@2.19.0` takes 3 to 4 seconds instead of 12 to 13.
- The guard accepts commands with plain variables, and names an alternative when it refuses one.
- New projects save decisions in `.reuse-decisions/`. An existing `.claude/reuse-decisions/` stays in use.
- Works with Python 3.9. If `python3` is too old, the guard now refuses commands instead of letting them through.
- Decision records use schema 1.1.0. Older ones stay valid.
