"""install.py: which commands run, and that copying never touches files that are not its own."""

import importlib.util
import json
import types
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("reuse_first_install", ROOT / "install.py")
inst = importlib.util.module_from_spec(spec)
spec.loader.exec_module(inst)


@pytest.fixture
def machine(tmp_path, monkeypatch):
    """A fake home, a chosen set of installed programs, and a log of the commands that would run."""
    m = types.SimpleNamespace(home=tmp_path, programs=set(), ran=[], fail=None)
    monkeypatch.setattr(inst.Path, "home", staticmethod(lambda: tmp_path))
    monkeypatch.setattr(inst.shutil, "which", lambda p: f"/bin/{p}" if p in m.programs else None)

    def run(argv, **kw):
        assert not kw.get("shell")
        m.ran.append(" ".join(argv))
        return types.SimpleNamespace(returncode=int(bool(m.fail and m.fail in argv)))

    monkeypatch.setattr(inst.subprocess, "run", run)
    monkeypatch.setattr("builtins.input", lambda _: pytest.fail("asked a question"))
    return m


def tree(folder):
    return {p.relative_to(folder).as_posix(): p.read_bytes() for p in folder.rglob("*") if p.is_file()}


@pytest.mark.parametrize("agent,expected", [
    ("claude", ["/bin/claude plugin marketplace add dybowski-dev/reuse-first",
                "/bin/claude plugin install reuse-first@reuse-first"]),
    ("codex", ["/bin/codex plugin marketplace add dybowski-dev/reuse-first",
               "/bin/codex plugin add reuse-first@reuse-first"]),
    ("copilot", ["/bin/copilot plugin marketplace add dybowski-dev/reuse-first",
                 "/bin/copilot plugin install reuse-first@reuse-first"]),
    ("antigravity", ["/bin/agy plugin install https://github.com/dybowski-dev/reuse-first"]),
])
def test_native_commands(machine, agent, expected):
    machine.programs = {inst.AGENTS[agent].programs[0]}
    assert inst.main(["--agent", agent, "--yes"]) == 0
    assert machine.ran == expected


def test_dry_run_changes_nothing(machine, capsys):
    machine.programs = {"claude", "opencode"}
    assert inst.main(["--dry-run"]) == 0
    assert machine.ran == [] and tree(machine.home) == {}
    assert "claude plugin install" in capsys.readouterr().out


def test_yes_leaves_out_agents_without_a_guard_unless_named(machine, capsys):
    machine.programs = {"claude", "codex", "opencode"}
    assert inst.main(["--yes"]) == 0
    assert all(c.startswith("/bin/claude") for c in machine.ran) and tree(machine.home) == {}
    assert capsys.readouterr().out.count("name it with --agent") == 2


def test_no_answer_means_no(machine, monkeypatch):
    machine.programs = {"claude"}

    def closed(_):
        raise EOFError
    monkeypatch.setattr("builtins.input", closed)
    assert inst.main([]) == 0
    assert machine.ran == []


def test_failure_stops_that_agent_and_is_reported(machine, capsys):
    machine.programs, machine.fail = {"claude", "codex"}, "marketplace"
    assert inst.main(["--agent", "claude", "--agent", "codex", "--yes"]) == 1
    assert len(machine.ran) == 2  # one failed command per agent, the second step never runs
    assert "done." not in capsys.readouterr().out


def test_missing_program_and_no_agent(machine):
    assert inst.main(["--agent", "codex", "--yes"]) == 1
    assert inst.main(["--yes"]) == 1


@pytest.mark.parametrize("bad", ["--upload-pack=x/y", "a/b;c", "https://x/y", "nope"])
def test_source_is_a_repo_or_a_folder(machine, bad):
    with pytest.raises(SystemExit):
        inst.main([f"--source={bad}", "--agent", "claude", "--yes"])
    assert machine.ran == []


def test_copy_update_and_uninstall_round_trip(machine):
    mine = machine.home / ".config/opencode/skills/mine/SKILL.md"
    mine.parent.mkdir(parents=True)
    mine.write_text("my own skill")
    skills = mine.parents[1]
    before = tree(machine.home)

    assert inst.main(["--agent", "opencode", "--yes"]) == 0
    cli = skills / "reuse-research/scripts/reuse_intel.py"
    assert cli.read_bytes() == (ROOT / "skills/reuse-research/scripts/reuse_intel.py").read_bytes()
    assert not list(skills.rglob("*.pyc"))

    # an update drops files that the new version no longer has, and tolerates Python's cache
    record = json.loads((skills / inst.RECORD).read_text())
    gone = skills / "reuse-research/scripts/gone.py"
    gone.write_text("x")
    record["files"]["reuse-research/scripts/gone.py"] = inst.digest(gone)
    (skills / inst.RECORD).write_text(json.dumps(record))
    cache = cli.parent / "__pycache__"
    cache.mkdir()
    (cache / "reuse_intel.cpython-314.pyc").write_bytes(b"x")
    assert inst.main(["--agent", "opencode", "--yes"]) == 0
    assert not gone.exists()

    assert inst.main(["--agent", "opencode", "--yes", "--uninstall"]) == 0
    assert tree(machine.home) == before
    assert not (skills / "reuse-research").exists()


def test_changed_files_survive_update_and_uninstall(machine, capsys):
    folder = machine.home / "skills"
    assert inst.main(["--dir", str(folder), "--yes"]) == 0
    skill = folder / "reuse-research/SKILL.md"
    skill.write_text("edited")
    assert inst.main(["--dir", str(folder), "--yes"]) == 1
    assert skill.read_text() == "edited"
    assert inst.main(["--dir", str(folder), "--yes", "--uninstall"]) == 0
    assert tree(folder) == {"reuse-research/SKILL.md": b"edited"}
    assert "kept" in capsys.readouterr().out


def test_existing_skill_of_the_same_name_is_not_replaced(machine):
    other = machine.home / "skills/adopt-and-adapt/SKILL.md"
    other.parent.mkdir(parents=True)
    other.write_text("someone else's")
    assert inst.main(["--dir", str(machine.home / "skills"), "--yes"]) == 1
    assert tree(machine.home) == {"skills/adopt-and-adapt/SKILL.md": b"someone else's"}


def test_a_linked_skill_folder_is_refused(machine):
    real = machine.home / "real"
    real.mkdir()
    (machine.home / "skills").mkdir()
    try:
        (machine.home / "skills/reuse-research").symlink_to(real, target_is_directory=True)
    except OSError:
        pytest.skip("links need extra rights here")
    assert inst.main(["--dir", str(machine.home / "skills"), "--yes"]) == 1
    assert not any(real.iterdir())


@pytest.mark.parametrize("name", ["../victim", "reuse-research/../../victim", "other/x", "/etc/hosts"])
def test_an_edited_record_cannot_remove_other_files(machine, name):
    victim = machine.home / "victim"
    victim.write_text("keep")
    folder = machine.home / "skills"
    folder.mkdir()
    (folder / inst.RECORD).write_text(json.dumps({"files": {name: inst.digest(victim)}}))
    assert inst.main(["--dir", str(folder), "--yes", "--uninstall"]) == 1
    assert victim.read_text() == "keep"
