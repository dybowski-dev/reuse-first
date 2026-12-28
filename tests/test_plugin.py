"""Plugin packaging: manifests, hook wiring, agent names, the SessionStart policy hook and the agent-scoped guard."""

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
PLUGIN = json.loads((ROOT / ".claude-plugin" / "plugin.json").read_text())
MARKET = json.loads((ROOT / ".claude-plugin" / "marketplace.json").read_text())
HOOKS = json.loads((ROOT / "hooks" / "hooks.json").read_text())["hooks"]
GUARD = ROOT / "skills" / "reuse-research" / "hooks" / "readonly_bash.py"
POLICY_HOOK = ROOT / "hooks" / "session_policy.py"


def frontmatter(path: Path) -> dict:
    text = path.read_text()
    m = re.match(r"---\n(.*?)\n---\n", text, re.S)
    assert m, f"{path} has no frontmatter"
    return yaml.safe_load(m.group(1))


def hook_commands(event: str) -> list[str]:
    return [h["command"] for entry in HOOKS[event] for h in entry["hooks"]]


def test_marketplace_lists_this_plugin_at_the_root():
    entry = next(p for p in MARKET["plugins"] if p["name"] == PLUGIN["name"])
    assert entry["source"] == "./"


def test_plugin_name_is_allowed():
    assert re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", PLUGIN["name"])
    assert not re.search(r"claude|anthropic", PLUGIN["name"])


@pytest.mark.parametrize("event", ["PreToolUse", "SessionStart"])
def test_hook_commands_point_at_shipped_files(event):
    for cmd in hook_commands(event):
        m = re.search(r'"\$\{CLAUDE_PLUGIN_ROOT\}/([^"]+)"', cmd)
        assert m, f"hook path must be quoted and plugin-relative: {cmd}"
        assert (ROOT / m.group(1)).is_file(), m.group(1)


def test_guard_hook_is_scoped_to_the_research_agent():
    (cmd,) = [c for c in hook_commands("PreToolUse") if "install_check.py" not in c]
    guard, _, without_python = cmd.partition(" || ")
    assert guard.endswith("--only-agent reuse-researcher")
    assert "reuse-researcher" in without_python and "exit 2" in without_python
    assert HOOKS["PreToolUse"][0]["matcher"] == "Bash|Read|Grep|Glob"


def test_research_skill_names_the_plugin_agent_and_its_manual():
    # A bare `reuse-researcher` silently falls back to general-purpose inside a plugin (seen live).
    text = (ROOT / "skills" / "reuse-research" / "SKILL.md").read_text()
    agent = frontmatter(ROOT / "agents" / "reuse-researcher.md")
    assert f"`{PLUGIN['name']}:{agent['name']}`" in text
    assert "context" not in frontmatter(ROOT / "skills" / "reuse-research" / "SKILL.md")  # quick runs in the main session
    manual = "skills/reuse-research/references/full-research.md"
    assert (ROOT / manual).is_file() and manual in (ROOT / "agents" / "reuse-researcher.md").read_text()


@pytest.mark.parametrize("skill", ["reuse-research", "adopt-and-adapt"])
def test_skills_fit_every_agent(skill):
    """The shared Agent Skills format: name equals the folder, description at most 1024 characters."""
    path = ROOT / "skills" / skill / "SKILL.md"
    meta = frontmatter(path)
    assert meta["name"] == skill and len(meta["description"]) <= 1024
    assert path.stat().st_size < 10_000
    for link in re.findall(r"\]\((?!https?:)([^)#]+)\)", path.read_text()):
        assert (path.parent / link).is_file(), link


def test_agent_has_no_write_tools_and_no_ignored_fields():
    agent = frontmatter(ROOT / "agents" / "reuse-researcher.md")
    tools = {t.strip() for t in agent["tools"].split(",")}
    assert not tools & {"Edit", "Write", "NotebookEdit", "Agent"}
    assert not set(agent) & {"hooks", "mcpServers", "permissionMode"}  # plugin agents ignore these


def test_adopt_skill_finds_the_cli_next_door():
    text = (ROOT / "skills" / "adopt-and-adapt" / "SKILL.md").read_text()
    m = re.search(r'CLI="\$\{CLAUDE_SKILL_DIR\}/([^"]+)"', text)
    assert m and (ROOT / "skills" / "adopt-and-adapt" / m.group(1)).is_file()


def run(script: Path, event, *args, env=None):
    return subprocess.run([sys.executable, "-I", str(script), *args], input=json.dumps(event), capture_output=True,
                          text=True, timeout=30, env=env)


def denied(r) -> bool:
    return r.returncode == 0 and '"deny"' in r.stdout


TOUCH = {"tool_name": "Bash", "tool_input": {"command": "touch probe.txt"}}


@pytest.mark.parametrize("agent_type", ["reuse-researcher", "reuse-first:reuse-researcher"])
def test_scoped_guard_checks_the_research_agent(agent_type):
    assert denied(run(GUARD, {**TOUCH, "agent_type": agent_type}, "--only-agent", "reuse-researcher"))


@pytest.mark.parametrize("agent_type", [None, "general-purpose", "other:reuse-researcher-2", "reuse-researcher-x"])
def test_scoped_guard_passes_other_agents_through(agent_type):
    event = {**TOUCH, **({"agent_type": agent_type} if agent_type else {})}
    r = run(GUARD, event, "--only-agent", "reuse-researcher")
    assert r.returncode == 0 and r.stdout.strip() == ""


def test_unscoped_guard_checks_everything():
    assert denied(run(GUARD, TOUCH))


def test_session_policy_hook_injects_the_policy(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    r = run(POLICY_HOOK, {"hook_event_name": "SessionStart"})
    out = json.loads(r.stdout)["hookSpecificOutput"]
    assert r.returncode == 0 and out["hookEventName"] == "SessionStart"
    assert out["additionalContext"] == (ROOT / "policy" / "reuse-first.md").read_text().strip()
    assert "reuse-research" in out["additionalContext"]


def test_session_start_mentions_saved_decisions(tmp_path):
    base = tmp_path / ".reuse-decisions"
    base.mkdir()
    (tmp_path / ".git").mkdir()
    (base / "x.json").write_text(json.dumps({"feature_id": "x", "decision": "BUILD_FROM_SCRATCH", "status": "FINAL"}))
    (base / "broken.json").write_text("{")
    env = {"PATH": "/usr/bin:/bin", "HOME": str(tmp_path)}
    r = subprocess.run([sys.executable, "-I", str(POLICY_HOOK)], input="{}", capture_output=True, text=True,
                       env=env, cwd=tmp_path)
    text = json.loads(r.stdout)["hookSpecificOutput"]["additionalContext"]
    assert "1 saved reuse decision, 0 due a recheck" in text and "decisions WORDS" in text

    (tmp_path / ".claude" / "config").mkdir(parents=True)
    (tmp_path / ".claude" / "config" / "reuse-policy.yaml").write_text("output: [broken")
    r = subprocess.run([sys.executable, "-I", str(POLICY_HOOK)], input="{}", capture_output=True, text=True,
                       env=env, cwd=tmp_path)
    assert r.returncode == 0 and "reuse-research" in json.loads(r.stdout)["hookSpecificOutput"]["additionalContext"]


@pytest.mark.parametrize("value", ["off", "0", "false", "OFF"])
def test_session_policy_hook_can_be_turned_off(value):
    r = run(POLICY_HOOK, {}, env={"REUSE_FIRST_POLICY": value, "PATH": "/usr/bin:/bin"})
    assert r.returncode == 0 and r.stdout == ""


def test_plugin_json_is_the_only_version():
    sys.path.insert(0, str(ROOT / "skills/reuse-research/scripts"))
    from lib import http, model
    version = json.loads((ROOT / ".claude-plugin/plugin.json").read_text())["version"]
    assert version == model.TOOL_VERSION
    assert http.USER_AGENT.startswith(f"reuse-first/{version} ")
