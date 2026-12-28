# Working on reuse-first

For coding agents (and people) who change this repository. To *use* the plugin, read [README.md](README.md).

## Before you say it's done

```sh
uv run --with pytest --with hypothesis --with pyyaml pytest -q tests
uvx ruff check .
claude plugin validate . --strict      # if you have Claude Code
python3 assets/build.py                # after changing it; commit the SVG files it writes
```

CI runs the tests on Linux, macOS and Windows, and the other checks on Linux.

## Rules

- **Python 3.9, standard library only.** The hooks run with whatever `python3` the user has.
- **No network in tests.** They use recorded answers from `tests/fixtures`. `tests/test_live_smoke.py` is the exception and
  is skipped by default.
- **Don't loosen the read-only guard** (`skills/reuse-research/hooks/readonly_bash.py`) to make a command work. If you allow
  something new, add tests for the ways it could be misused. If the guard can't run, it must block.
- **Say when something wasn't checked.** A failed lookup is reported as unknown, never as clean.
- **Private names stay private.** The install check must not look up packages that come from a private registry, a path or a
  git address.
- **Wording decides behaviour.** Skill descriptions and `policy/reuse-first.md` decide when an agent checks. After changing
  them, run `python3 evals/run_evals.py trigger`. It uses the user's Claude plan or API credit, so ask first.
- **Old decision records stay valid.** Don't change `skills/reuse-research/references/decision-schema.md` in a way that
  breaks saved ones.
- **Keep output short.** Agents read it. Details belong in `--format json`.
- The version is in `.claude-plugin/plugin.json`, and `TOOL_VERSION` in `scripts/lib/model.py` must match it. A test
  compares them. List changes that users will notice in `CHANGELOG.md`.
- Don't add a `CLAUDE.md` here: the plugin check in CI fails with one in this folder.

## Where things are

| Folder | What it holds |
|---|---|
| `skills/` | The two skills. The command-line tool is in `skills/reuse-research/scripts` |
| `agents/` | The read-only research agent for Claude Code |
| `hooks/` | The session reminder and the install check |
| `policy/` | The reminder text itself |
| `evals/` | Tests with a real agent, and the sample shop they use |
| `install.py` | Installs into the other agents |

More: [CONTRIBUTING.md](CONTRIBUTING.md) and [docs/how-it-works.md](docs/how-it-works.md).
