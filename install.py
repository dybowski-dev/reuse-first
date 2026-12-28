#!/usr/bin/env python3
"""Installs reuse-first for the coding agents on this computer.

    python3 install.py                      show the agents found, ask, install
    python3 install.py --agent codex        only this agent (repeat for more)
    python3 install.py --dir ~/x/skills     any other agent: copy the skills into its skills folder
    python3 install.py --dry-run            only show what would happen
    python3 install.py --uninstall          remove it again

Claude Code, Codex, Copilot CLI and Antigravity have their own plugin commands; this script runs those. For Cursor and
OpenCode it copies the two skills into their skills folder, and remembers what it copied. It never replaces or removes
a file that it did not put there or that you changed since. Run it again to update.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess  # noqa: S404 - runs the agents' own plugin commands, without a shell
import sys
from pathlib import Path
from typing import NamedTuple

ROOT = Path(__file__).resolve().parent
REPO = "dybowski-dev/reuse-first"
PLUGIN = "reuse-first@reuse-first"
SKILLS = ("reuse-research", "adopt-and-adapt")
RECORD = ".reuse-first.json"
SKIP = shutil.ignore_patterns("__pycache__", "*.pyc")


class Agent(NamedTuple):
    title: str
    programs: tuple[str, ...]
    install: tuple[tuple[str, ...], ...] = ()
    uninstall: tuple[tuple[str, ...], ...] = ()
    folder: str = ""      # copied agents: skills folder below the home folder
    guarded: bool = False  # the read-only guard is enforced there, not only asked for
    note: str = ""


MARKET = ("plugin", "marketplace")
AGENTS = {
    "claude": Agent("Claude Code", ("claude",),
                    ((*MARKET, "add", "{source}"), ("plugin", "install", PLUGIN)),
                    (("plugin", "uninstall", PLUGIN), (*MARKET, "remove", "reuse-first")), guarded=True,
                    note="Restart open sessions to load it."),
    "codex": Agent("Codex", ("codex",),
                   ((*MARKET, "add", "{source}"), ("plugin", "add", PLUGIN)),
                   (("plugin", "remove", PLUGIN), (*MARKET, "remove", "reuse-first")),
                   note="Open /hooks in Codex and trust the reuse-first hooks. The tool needs network access, which the "
                        "Codex sandbox blocks by default."),
    "copilot": Agent("Copilot CLI", ("copilot",),
                     ((*MARKET, "add", "{source}"), ("plugin", "install", PLUGIN)),
                     (("plugin", "uninstall", PLUGIN), (*MARKET, "remove", "reuse-first"))),
    "antigravity": Agent("Antigravity CLI", ("agy",),
                         (("plugin", "install", "{url}"),), (("plugin", "uninstall", "reuse-first"),)),
    "cursor": Agent("Cursor", ("cursor", "cursor-agent"), folder=".cursor/skills"),
    "opencode": Agent("OpenCode", ("opencode",), folder=".config/opencode/skills"),
}


class Problem(Exception):
    """Something the user has to sort out; shown without a traceback."""


# ------------------------------------------------------------------ finding agents
def program(agent: Agent) -> str | None:
    return next((p for p in map(shutil.which, agent.programs) if p), None)


def found(agent: Agent) -> bool:
    return bool(program(agent)) or bool(agent.folder) and (Path.home() / agent.folder).parent.is_dir()


# ------------------------------------------------------------------ agents with their own plugin commands
def commands(agent: Agent, source: str, uninstall: bool) -> list[list[str]]:
    exe = program(agent) or agent.programs[0]
    url = source if Path(source).is_dir() else f"https://github.com/{source}"
    return [[exe, *(a.format(source=source, url=url) for a in line)]
            for line in (agent.uninstall if uninstall else agent.install)]


def run_all(lines: list[list[str]], keep_going: bool) -> None:
    failed = []
    sys.stdout.flush()  # our lines before the agent's own output
    for argv in lines:
        if subprocess.run(argv, stdin=subprocess.DEVNULL, check=False).returncode:  # noqa: S603 - fixed arguments
            failed.append(" ".join(argv))
            if not keep_going:
                break
    if failed:
        raise Problem("this command failed: " + "; ".join(failed))


# ------------------------------------------------------------------ agents that read a skills folder
def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read_record(folder: Path) -> dict[str, str]:
    try:
        files = json.loads((folder / RECORD).read_text(encoding="utf-8"))["files"]
    except FileNotFoundError:
        return {}
    except (OSError, ValueError, KeyError, TypeError) as e:
        raise Problem(f"{folder / RECORD} is unreadable ({e}). Nothing was changed.") from e
    for name in files:  # the file is editable, so do not let it point outside the two skill folders
        parts = Path(name).parts
        if parts[0] not in SKILLS or ".." in parts or Path(name).is_absolute():
            raise Problem(f"{folder / RECORD} lists an unexpected path: {name}. Nothing was changed.")
    return files


def changed_files(folder: Path, files: dict[str, str]) -> list[str]:
    return sorted(n for n, h in files.items() if (folder / n).is_file() and digest(folder / n) != h)


def check_copy(folder: Path) -> dict[str, str]:
    """What an earlier run copied; raises when copying now would overwrite someone else's work."""
    files = read_record(folder)
    changed = changed_files(folder, files)
    if changed:
        raise Problem("you changed these files, so they were left alone: "
                      + ", ".join(str(folder / n) for n in changed))
    for skill in SKILLS:
        target = folder / skill
        if target.is_symlink():
            raise Problem(f"{target} is a link. Remove it first if you want a copy there.")
        for path in target.rglob("*") if target.exists() else ():
            name = path.relative_to(folder).as_posix()
            if path.is_symlink() or path.is_file() and name not in files and path.suffix != ".pyc":
                raise Problem(f"{path} was not put there by this installer. Move {target} away first.")
    return files


def remove_files(folder: Path, names: list[str]) -> None:
    for name in names:
        path = folder / name
        path.unlink(missing_ok=True)
        for cached in (path.parent / "__pycache__").glob(f"{path.stem}.*.pyc"):
            cached.unlink()
    for skill in SKILLS:
        subfolders = [p for p in (folder / skill).rglob("*") if p.is_dir() and not p.is_symlink()]
        for sub in [*sorted(subfolders, key=lambda p: len(p.parts), reverse=True), folder / skill]:
            if sub.is_dir() and not any(sub.iterdir()):
                sub.rmdir()


def copy_skills(folder: Path) -> None:
    old = check_copy(folder)
    folder.mkdir(parents=True, exist_ok=True)
    new = {}
    for skill in SKILLS:
        shutil.copytree(ROOT / "skills" / skill, folder / skill, dirs_exist_ok=True, ignore=SKIP)
        for path in (ROOT / "skills" / skill).rglob("*"):
            if path.is_file() and path.suffix != ".pyc":
                name = path.relative_to(ROOT / "skills").as_posix()
                new[name] = digest(folder / name)
    remove_files(folder, [n for n in old if n not in new])
    (folder / RECORD).write_text(json.dumps({"files": new}, indent=1) + "\n", encoding="utf-8")


def remove_skills(folder: Path) -> list[str]:
    """Removes what was copied. Returns the files that stay because they were changed."""
    files = read_record(folder)
    if not files:
        raise Problem(f"nothing from this installer in {folder}")
    kept = changed_files(folder, files)
    remove_files(folder, [n for n in files if n not in kept])
    (folder / RECORD).unlink()
    return kept


# ------------------------------------------------------------------ command line
def describe(agent: Agent, folder: Path | None, source: str, uninstall: bool) -> list[str]:
    if folder:
        return [f"{'remove the copied skills from' if uninstall else 'copy the two skills to'} {folder}"]
    return [" ".join([Path(c[0]).stem, *c[1:]]) for c in commands(agent, source, uninstall)]


def apply(agent: Agent, folder: Path | None, source: str, uninstall: bool) -> None:
    if not folder:
        run_all(commands(agent, source, uninstall), keep_going=uninstall)
    elif uninstall:
        kept = remove_skills(folder)
        if kept:
            print("  kept, because you changed them: " + ", ".join(kept))
    else:
        copy_skills(folder)


def ask(question: str) -> bool:
    try:
        return input(f"{question} [y/N] ").strip().lower() in ("y", "yes")
    except EOFError:
        return False


def source_arg(value: str) -> str:
    if Path(value).is_dir():
        return str(Path(value).resolve())
    if re.fullmatch(r"[A-Za-z0-9][\w.-]*/[A-Za-z0-9_][\w.-]*", value):
        return value
    raise argparse.ArgumentTypeError("expected OWNER/REPO or a local folder")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--agent", action="append", choices=list(AGENTS), default=[], help="only this agent; repeatable")
    ap.add_argument("--dir", action="append", type=Path, default=[], help="copy the skills into this skills folder")
    ap.add_argument("--dry-run", action="store_true", help="show what would happen and stop")
    ap.add_argument("--yes", action="store_true",
                    help="do not ask; agents without an enforced read-only guard must be named with --agent")
    ap.add_argument("--uninstall", action="store_true")
    ap.add_argument("--source", type=source_arg, default=REPO, help=f"OWNER/REPO or local folder (default {REPO})")
    args = ap.parse_args(argv)

    chosen = [(AGENTS[k], Path.home() / AGENTS[k].folder if AGENTS[k].folder else None) for k in AGENTS
              if (k in args.agent if args.agent or args.dir else found(AGENTS[k]))]
    chosen += [(Agent(str(d), ()), d.expanduser().absolute()) for d in args.dir]
    if not chosen:
        print("No supported agent found. Name one with --agent, or give a skills folder with --dir.")
        return 1

    failed = 0
    for agent, folder in chosen:
        print(f"\n{agent.title}")
        for line in describe(agent, folder, args.source, args.uninstall):
            print(f"  {line}")
        named = args.agent or args.dir
        if not agent.guarded and not args.uninstall:
            print("  Note: here the agent is only told to stay read-only during research; nothing enforces it.")
        if args.dry_run:
            continue
        if not folder and not program(agent):
            print(f"  skipped: {agent.programs[0]} is not installed")
            failed += 1
            continue
        if args.yes and not agent.guarded and not named and not args.uninstall:
            print("  skipped: name it with --agent to install it without a question")
            continue
        if not args.yes and not ask("  Remove?" if args.uninstall else "  Install?"):
            print("  skipped")
            continue
        try:
            apply(agent, folder, args.source, args.uninstall)
        except (Problem, OSError) as e:
            print(f"  not done: {e}")
            failed += 1
            continue
        print("  done" + (f". {agent.note}" if agent.note and not args.uninstall else ""))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
