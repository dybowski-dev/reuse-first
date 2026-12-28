# Contributing

Bug reports and small fixes are welcome. For something larger, open an issue first.

If you work with a coding agent, point it to [AGENTS.md](AGENTS.md).

## Tests

You need [uv](https://docs.astral.sh/uv/). The tests don't use the network.

```sh
uv run --with pytest --with hypothesis --with pyyaml pytest -q tests
uvx ruff check .
```

The code runs on Python 3.9 and uses only the standard library. Please keep both.

To try your copy in Claude Code: `claude --plugin-dir /path/to/reuse-first`.

## Checking how agents behave

These run the real Claude Code on a copy of a small shop app and **use your Claude plan or API credit**:

```sh
python3 evals/run_evals.py trigger                        # does it check when it should, and only then?
python3 evals/run_evals.py research --ids internal-retry  # is the decision sound?
```

Run the first one after changing a skill description or `policy/reuse-first.md`: they decide when the agent checks.

## Pictures

`python3 assets/build.py` writes the SVG files. `assets/tapes/record.sh` records the GIF from real commands and needs
[vhs](https://github.com/charmbracelet/vhs).

## Security

Found a way around the guard? Please don't open an issue. See [SECURITY.md](SECURITY.md).
