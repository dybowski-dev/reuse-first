"""The install check: reading commands, keeping private names private, lookups, and the hook's answers."""

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest
from hypothesis import example, given, settings
from hypothesis import strategies as st

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "hooks"))

import install_check  # noqa: E402
from installs import commands, lookup, registries, shell  # noqa: E402
from lib.cache import Cache  # noqa: E402
from lib.http import Http  # noqa: E402

HOOK = ROOT / "hooks" / "install_check.py"
SETTINGS = ("NPM_", "PIP_", "UV_", "CARGO_", "YARN_", "BUN_", "VIRTUAL_ENV", "NODE_AUTH", "XDG_CONFIG", "APPDATA")


@pytest.fixture(autouse=True)
def clean_home(monkeypatch, tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    for name in list(os.environ):
        if name.upper().startswith(SETTINGS):
            monkeypatch.delenv(name)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setattr(registries.shutil, "which", lambda _name: None)
    return home


def found(text, cwd="/srv/project"):
    return [p.name + p.spec for i in commands.find(text, cwd) for p in i.packages]


def skipped(text):
    return [what for i in commands.find(text, "/srv/project") for what, _ in i.unchecked]


# -- reading commands -------------------------------------------------------
@pytest.mark.parametrize("text, expected", [
    ("npm install react", ["react"]),
    ("npm i -D typescript@5.4 @types/node", ["typescript@5.4", "@types/node"]),
    ("npm --prefix web install lodash", ["lodash"]),
    ("npm install --save-dev --tag next foo", ["foo"]),
    ("npm install my@npm:real@1.0.0", ["real@1.0.0"]),
    ("npm install", []),
    ("npm run add react", []),
    ("npm test && npm i a-b; pnpm add c-d | tee log", ["a-b", "c-d"]),
    ("pnpm add -w zod", ["zod"]),
    ("pnpm --filter web add zod", ["zod"]),
    ("pnpm dlx create-next-app@latest my-app", ["create-next-app@latest"]),
    ("yarn add left-pad", ["left-pad"]),
    ("yarn workspace web add left-pad", ["left-pad"]),
    ("yarn global add serve", ["serve"]),
    ("yarn install", []),
    ("bun add hono", ["hono"]),
    ("bunx cowsay hi there", ["cowsay"]),
    ("npx -y cowsay@1.5.0 hello", ["cowsay@1.5.0"]),
    ("npx -p typescript -p ts-node tsc --init", ["typescript", "ts-node"]),
    ("npm exec --package=yo -- yo node", ["yo"]),
    ("npm create vite@latest app -- --template react", ["create-vite@latest"]),
    ("npm init -y", []),
    ("npm init @scope", ["@scope/create"]),
    ("pip install requests==2.19.0 'flask>=2,<4'", ["requests==2.19.0", "flask>=2,<4"]),
    ("pip3.12 install -U Django_Rest.Framework", ["django-rest-framework"]),
    ("python3 -m pip install 'uvicorn[standard]>=0.20'", ["uvicorn>=0.20"]),
    (".venv/bin/pip install -r requirements.txt httpx", ["httpx"]),
    ("pip install -r requirements.txt", []),
    ("uv add httpx --group dev", ["httpx"]),
    ("uv pip install -q rich", ["rich"]),
    ("uv tool install ruff@0.3.0", ["ruff@0.3.0"]),
    ("uvx ruff check .", ["ruff"]),
    ("uvx --from httpie http GET example.com", ["httpie"]),
    ("uv run --with requests,rich python x.py", ["requests", "rich"]),
    ("uv run pytest", []),
    ("uv sync", []),
    ("pipx run black .", ["black"]),
    ("pipx inject poetry some-plugin", ["some-plugin"]),
    ("poetry add django@^4.0 --group web", ["django@^4.0"]),
    ("cargo add serde@1 --features derive", ["serde@1"]),
    ("cargo +nightly install ripgrep --version 14.0.0", ["ripgrep@=14.0.0"]),
    ("cargo install --path .", []),
    ("cargo build", []),
    ("sudo -H npm i -g yarn-tool", ["yarn-tool"]),
    ("timeout 60 npm i foo", ["foo"]),
    ("CI=1 npm i foo", ["foo"]),
    ("env CI=1 npm i foo", ["foo"]),
    ("if true; then npm i foo; fi", ["foo"]),
    ("(cd web && npm i foo)", ["foo"]),
    ("echo $(npm i foo)", ["foo"]),
    ("echo `npm i foo`", ["foo"]),
    ("bash -lc 'npm i foo && pip install bar'", ["foo", "bar"]),
    ("eval \"npm i foo\"", ["foo"]),
    ("bash <<'EOF'\nnpm i foo\nEOF\nnpm i bar", ["foo", "bar"]),
    ("npm i foo > out.log 2>&1", ["foo"]),
    ("npm i \\\n  foo \\\n  bar", ["foo", "bar"]),
    ("npm i foo # npm i bar", ["foo"]),
    # text that only mentions an install
    ("echo 'npm install foo'", []),
    ("git commit -m \"npm install foo\"", []),
    ("grep -r 'pip install' docs", []),
    ("cat > README.md <<EOF\nnpm install foo\nEOF", []),
    ("cat <<EOF | tee x\npip install foo\nEOF\nnpm i bar", ["bar"]),
])
def test_packages_are_found(text, expected):
    assert found(text) == expected


@pytest.mark.parametrize("text", [
    "npm i ./local", "npm i ../x.tgz", "npm i file:../x", "npm i user/repo", "npm i git+ssh://git@x.example/y.git",
    "pip install .", "pip install ./x", "pip install git+https://x.example/y", "pip install x @ https://x.example/y.whl",
    "pip install dist/x-1.0.whl", "cargo add x --git https://x.example/y", "cargo add x --path ../x",
    "npm i $PKG", "pip install \"$(cat name)\"", "cat names | xargs npm install", "npm i 'not a name!'",
    "npm install --unknown-option secret-value",
])
def test_other_sources_are_not_looked_up(text):
    assert "secret-value" not in found(text)
    assert skipped(text)


SHELL_TEXT = st.text(alphabet=st.sampled_from(list("npm i add pip uvx -p=@^~<>|&;(){}$`'\"\\\n#/.:ab1!*[]")), max_size=80)


@settings(max_examples=400, deadline=None)
@given(SHELL_TEXT)
@example("npm i $(")
@example("npm i <<")
@example("$('")
@example("npm i `\\")
def test_reading_never_fails(text):
    for prefix in ("", "npm i ", "pip install ", "cargo add "):
        for inst in commands.find(prefix + text, "/srv/project"):
            for p in inst.packages:
                assert not set(p.name) & set(" $`'\"\\\n;|&<>()")


def test_deep_nesting_ends():
    for text in ("$(" * 5000, "(" * 5000, "`" * 5000, "bash -c " * 5000, "npm i a " * 5000):
        shell.read(text)
        commands.find(text, "/srv/project")


# -- private names ----------------------------------------------------------
class Net:
    """A stand-in network. `sites` maps a part of the URL to (status, JSON)."""

    def __init__(self, sites=None, delay=0.0):
        self.sites, self.delay, self.asked = sites or {}, delay, []

    def __call__(self, method, url, headers, body, timeout):
        self.asked.append(url + " " + (body or b"").decode())
        time.sleep(self.delay)
        for part, reply in self.sites.items():
            if part in url:
                if isinstance(reply, Exception):
                    raise reply
                status, data = reply
                return status, {}, data if isinstance(data, bytes) else json.dumps(data).encode()
        return 404, {}, b""


def run(text, net, cwd, tmp_path, deadline=5.0):
    return install_check.examine(
        text, str(cwd), lambda: Http(Cache(tmp_path / "cache"), transport=net, retries=0), deadline)


CASES = [
    ("npm i secret-lib", ".npmrc", "registry=https://npm.corp.example/\n"),
    ("npm i @corp/secret-lib", ".npmrc", "@corp:registry=https://npm.corp.example/\n"),
    ("npm i secret-lib", ".npmrc", "registry=${NOT_SET_HERE}\n"),
    ("yarn add secret-lib", ".yarnrc.yml", "npmRegistryServer: \"https://npm.corp.example\"\n"),
    ("yarn add @corp/secret-lib", ".yarnrc.yml",
     "npmScopes:\n  corp:\n    npmAlwaysAuth: true\n    npmRegistryServer: \"https://npm.corp.example\"\n"),
    ("yarn add secret-lib", ".yarnrc", "registry \"https://npm.corp.example\"\n"),
    ("pnpm add @corp/secret-lib", "pnpm-workspace.yaml", "registries:\n  '@corp': https://npm.corp.example\n"),
    ("bun add secret-lib", "bunfig.toml", "[install]\nregistry = \"https://npm.corp.example\"\n"),
    ("bun add @corp/secret-lib", "bunfig.toml",
     "[install.scopes]\ncorp = { token = \"x\", url = \"https://npm.corp.example\" }\n"),
    ("uv add secret-lib", "pyproject.toml", "[[tool.uv.index]]\nname = \"c\"\nurl = \"https://py.corp.example/simple\"\n"),
    ("uv add secret-lib", "uv.toml", "extra-index-url = [\"https://py.corp.example/simple\"]\n"),
    ("uv add secret-lib", "pyproject.toml", "[tool.uv.sources]\nsecret_lib = { workspace = true }\n"),
    ("poetry add secret-lib", "pyproject.toml",
     "[[tool.poetry.source]]\nname = \"c\"\nurl = \"https://py.corp.example/simple\"\n"),
    (".venv/bin/pip install secret-lib", ".venv/pip.conf", "[global]\nextra-index-url =\n  https://py.corp.example/\n"),
    ("cargo add secret-lib", ".cargo/config.toml", "[source.crates-io]\nreplace-with = \"corp\"\n"),
    ("cargo add secret-lib", ".cargo/config.toml", "[registry]\ndefault = \"corp\"\n"),
    ("cargo add secret-lib", ".cargo/config.toml", "[source]\ncrates-io = { replace-with = \"corp\" }\n"),
    ("uv add secret-lib", "uv.toml", "extra-index-url = [\n  # ours\n  \"https://py.corp.example/simple\",\n]\n"),
    ("uv add secret-lib", "pyproject.toml",
     "[tool.uv]\nindex = [\n  { name = \"c\", url = \"https://py.corp.example/simple\" },\n]\n"),
    ("(cd /elsewhere); npm i secret-lib", ".npmrc", "registry = \"https://npm.corp.example\"\n"),
    ("npm i secret-lib --registry https://npm.corp.example", None, ""),
    ("npm i @corp/secret-lib --@corp:registry=https://npm.corp.example", None, ""),
    ("NPM_CONFIG_REGISTRY=https://npm.corp.example npm i secret-lib", None, ""),
    ("export npm_config_registry=$CORP; npm i secret-lib", None, ""),
    ("pip install secret-lib --extra-index-url https://py.corp.example/simple", None, ""),
    ("pip install -ihttps://py.corp.example/simple secret-lib", None, ""),
    ("PIP_INDEX_URL=https://py.corp.example/simple pip install secret-lib", None, ""),
    ("pip install --no-index --find-links ./wheels secret-lib", None, ""),
    ("UV_INDEX=corp=https://py.corp.example/simple uv add secret-lib", None, ""),
    ("cargo add secret-lib --registry corp", None, ""),
    ("cd \"$SOMEWHERE\" && npm i secret-lib", None, ""),
]


@pytest.mark.parametrize("text, name, content", CASES)
@pytest.mark.parametrize("place", ["project", "parent"])
def test_private_names_stay_here(text, name, content, place, tmp_path):
    project = tmp_path / "work" / "app"
    project.mkdir(parents=True)
    if name:
        target = (project if place == "project" or name.startswith(".venv") else project.parent) / name
        target.parent.mkdir(exist_ok=True)
        target.write_text(content)
    net = Net()
    findings, notes = run(text, net, project, tmp_path)
    assert net.asked == [] and findings == []
    assert any("secret-lib" in n for n in notes)


@pytest.mark.parametrize("path, content, text", [
    (".npmrc", "registry=https://npm.corp.example\n", "npm i secret-lib"),
    (".config/pip/pip.conf", "[global]\nindex-url = https://py.corp.example/simple\n", "pip install secret-lib"),
    (".config/uv/uv.toml", "[[index]]\nurl = \"https://py.corp.example/simple\"\n", "uvx secret-lib"),
    (".cargo/config.toml", "[registry]\ndefault = \"corp\"\n", "cargo install secret-lib"),
])
def test_user_wide_settings_count(path, content, text, clean_home, tmp_path):
    target = clean_home / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content)
    net = Net()
    run(text, net, tmp_path, tmp_path)
    assert net.asked == []


def test_settings_of_the_folder_after_cd_count(tmp_path):
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / ".npmrc").write_text("registry=https://npm.corp.example\n")
    net = Net()
    run("cd app && npm i secret-lib", net, tmp_path, tmp_path)
    run("npm --prefix app i secret-lib", net, tmp_path, tmp_path)
    assert net.asked == []


def test_a_workspace_member_is_not_looked_up(tmp_path):
    (tmp_path / "packages" / "secret-lib").mkdir(parents=True)
    (tmp_path / "node_modules").mkdir()
    try:
        (tmp_path / "node_modules" / "secret-lib").symlink_to(tmp_path / "packages" / "secret-lib")
    except OSError:
        pytest.skip("no symlinks here")
    net = Net()
    run("npm i secret-lib", net, tmp_path, tmp_path)
    assert net.asked == []


def test_public_settings_and_other_scopes_do_not_stop_the_check(tmp_path):
    (tmp_path / ".npmrc").write_text("registry=https://registry.npmjs.org/\n@corp:registry=https://npm.corp.example\n")
    net = Net()
    run("npm i some-lib", net, tmp_path, tmp_path)
    assert net.asked


def test_a_name_unknown_to_the_registry_goes_nowhere_else(tmp_path):
    net = Net()
    run("npm i internal-tool; pip install internal-tool; cargo add internal-tool", net, tmp_path, tmp_path)
    assert {u.split("/")[2] for u in net.asked} == {"registry.npmjs.org", "pypi.org", "index.crates.io"}


# -- lookups ----------------------------------------------------------------
NPM_OK = (200, {"version": "1.0.0", "repository": {"url": "git+https://x.example/y.git"}})
CLEAN = (200, {})


def test_clean_package_is_silent(tmp_path):
    net = Net({"registry.npmjs.org": NPM_OK, "api.osv.dev": CLEAN})
    assert run("npm i some-ordinary-lib", net, tmp_path, tmp_path) == ([], [])


def test_missing_package_with_a_hint(tmp_path):
    findings, _ = run("pip install reqests", Net(), tmp_path, tmp_path)
    assert findings[0].kind == "missing" and "Did you mean requests?" in findings[0].text


def test_missing_scoped_package_when_logged_in(tmp_path, clean_home):
    (clean_home / ".npmrc").write_text("//registry.npmjs.org/:_authToken=not-a-real-one\n")
    findings, notes = run("npm i @me/private", Net(), tmp_path, tmp_path)
    assert findings == [] and "private" in notes[0] and "not-a-real-one" not in str(notes)


@pytest.mark.parametrize("vuln", [{"id": "MAL-2024-1"}, {"id": "GHSA-x", "aliases": ["MAL-2024-1"]}])
def test_malicious_package(tmp_path, vuln):
    net = Net({"registry.npmjs.org": NPM_OK, "api.osv.dev": (200, {"vulns": [vuln]})})
    findings, _ = run("npm i some-ordinary-lib", net, tmp_path, tmp_path)
    assert findings[0].kind == "malicious" and "MAL-2024-1" in findings[0].text


def test_withdrawn_report_is_ignored(tmp_path):
    net = Net({"registry.npmjs.org": NPM_OK,
               "api.osv.dev": (200, {"vulns": [{"id": "MAL-2024-1", "withdrawn": "2024-01-01T00:00:00Z"}]})})
    assert run("npm i some-ordinary-lib", net, tmp_path, tmp_path) == ([], [])


@pytest.mark.parametrize("listed, kind", [("CVE-2024-9", "exploited"), ("CVE-2024-8", None)])
def test_exploited_vulnerability(tmp_path, listed, kind):
    vuln = {"id": "GHSA-x", "aliases": ["CVE-2024-9"], "affected": [
        {"package": {"ecosystem": "npm"}, "ranges": [{"type": "SEMVER", "events": [{"fixed": "0.9.0"}, {"fixed": "1.0.4"}]}]}]}
    net = Net({"registry.npmjs.org": NPM_OK, "api.osv.dev": (200, {"vulns": [vuln]}),
               "cisa.gov": (200, {"vulnerabilities": [{"cveID": listed}]})})
    findings, _ = run("npm i some-ordinary-lib", net, tmp_path, tmp_path)
    assert [f.kind for f in findings] == ([kind] if kind else [])
    if kind:
        assert "1.0.4 or newer" in findings[0].text


def test_placeholder(tmp_path):
    net = Net({"registry.npmjs.org": (200, {"version": "0.0.1-security", "repository": "npm/security-holder"})})
    assert run("npm i crossenv", net, tmp_path, tmp_path)[0][0].kind == "placeholder"


@pytest.mark.parametrize("count, kinds, noted", [(120, ["lookalike"], False), (900_000, [], False), (None, [], True)])
def test_lookalike_needs_few_downloads(tmp_path, count, kinds, noted):
    net = Net({"api.npmjs.org": (200, {"downloads": count}), "registry.npmjs.org": NPM_OK, "api.osv.dev": CLEAN})
    findings, notes = run("npm i expresss", net, tmp_path, tmp_path)
    assert [f.kind for f in findings] == kinds and bool(notes) == noted


@pytest.mark.parametrize("ecosystem, name, near", [
    ("npm", "lodahs", "lodash"), ("npm", "cross_env", "cross-env"), ("npm", "types-node", "@types/node"),
    ("pypi", "python-dateutils", "python-dateutil"), ("pypi", "requests", None), ("npm", "react", None),
    ("npm", "my-very-own-package", None), ("npm", "abc", None), ("cargo", "serdee", None),
])
def test_lookalike_names(ecosystem, name, near):
    assert lookup.lookalike(ecosystem, name) == near


def test_popular_names_are_never_lookalikes():
    for ecosystem in ("npm", "pypi"):
        names = lookup.popular(ecosystem)["names"]
        assert len(names) == 5000
        assert not [n for n in names if lookup.lookalike(ecosystem, n)]


VERSIONS = ["0.3.1", "0.4.0", "1.0.0", "1.4.2", "1.4.9", "1.9.0", "2.0.0rc1", "2.0.0", "2.1.0"]


@pytest.mark.parametrize("ecosystem, spec, expected", [
    ("npm", "@^1.4.2", "1.9.0"), ("npm", "@~1.4.2", "1.4.9"), ("npm", "@1", "1.9.0"), ("npm", "@1.x", "1.9.0"),
    ("npm", "@^0.3.0", "0.3.1"), ("npm", "@>=1 <2", "1.9.0"), ("npm", "@1 || 2", "?"),
    ("pypi", "~=1.4.0", "1.4.9"), ("pypi", ">=1,<2", "1.9.0"), ("pypi", "==1.4.*", "1.4.9"),
    ("pypi", "!=2.1.0", "2.0.0"), ("pypi", "==1.0", "1.0.0"), ("pypi", "@^1.0", "1.9.0"),
    ("cargo", "@1", "1.9.0"), ("cargo", "@0.3", "0.3.1"), ("cargo", "@=1.0.0", "1.0.0"),
])
def test_version_choice(ecosystem, spec, expected):
    wanted = lookup.constraints(ecosystem, spec)
    assert ("?" if wanted is None else lookup.newest(VERSIONS, wanted)) == expected


@settings(max_examples=300, deadline=None)
@given(st.sampled_from(["npm", "pypi", "cargo"]), st.text(alphabet="0123456789.^~<>=!,|x* @-abv", max_size=20))
def test_constraints_never_fail(ecosystem, spec):
    wanted = lookup.constraints(ecosystem, spec)
    if wanted is not None:
        lookup.newest(VERSIONS, wanted)


# -- when things go wrong ---------------------------------------------------
def test_offline_lets_the_install_go_on(tmp_path):
    net = Net({"": OSError("no network")})
    findings, notes = run("npm i foo-lib; pip install bar-lib", net, tmp_path, tmp_path)
    assert findings == [] and len(notes) == 2 and all("did not answer" in n for n in notes)


def test_slow_network_stops_at_the_deadline(tmp_path):
    start = time.monotonic()
    findings, notes = run("npm i foo-lib bar-lib", Net(delay=3), tmp_path, tmp_path, deadline=0.3)
    assert time.monotonic() - start < 2 and findings == [] and len(notes) == 2


@pytest.mark.parametrize("data", [b"not json", b"[]", b"null", b"{\"versions\": 3}", b"\"x\""])
def test_strange_answers_do_not_block(tmp_path, data):
    findings, _ = run("npm i foo-lib foo-two@^1; pip install bar-lib; cargo add baz-lib", Net({"": (200, data)}),
                      tmp_path, tmp_path)
    assert findings == []


def test_very_many_packages_are_limited(tmp_path):
    net = Net({"registry.npmjs.org": NPM_OK, "api.osv.dev": CLEAN})
    _, notes = run("npm i " + " ".join(f"some-lib-{i}" for i in range(60)), net, tmp_path, tmp_path)
    assert len(notes) == 60 - install_check.MAX_PACKAGES


def test_npx_with_a_local_command_is_not_looked_up(tmp_path):
    bin_dir = tmp_path / "node_modules" / ".bin"
    bin_dir.mkdir(parents=True)
    (bin_dir / "some-tool").write_text("")
    (bin_dir / "some-tool.cmd").write_text("")
    net = Net()
    assert run("npx some-tool .", net, tmp_path, tmp_path) == ([], []) and net.asked == []


# -- the hook's answer ------------------------------------------------------
F = lookup.Finding


def test_answers():
    ask = install_check.answer
    assert ask([], [], True) is None
    for kind in ("missing", "malicious", "placeholder", "exploited", "lookalike"):
        assert ask([F(kind, "x")], [], True)["hookSpecificOutput"]["permissionDecision"] == "ask"
    for kind in ("missing", "malicious", "placeholder", "exploited"):
        assert ask([F(kind, "x")], [], False)["hookSpecificOutput"]["permissionDecision"] == "deny"
    warned = ask([F("lookalike", "x")], [], False)["hookSpecificOutput"]
    assert "permissionDecision" not in warned and "x" in warned["additionalContext"]
    noted = ask([], ["a: b"], True)["hookSpecificOutput"]
    assert "permissionDecision" not in noted and "not checked" in noted["additionalContext"]


def test_only_claude_code_is_asked(monkeypatch):
    monkeypatch.setenv("CLAUDE_CODE_ENTRYPOINT", "cli")
    assert install_check.can_ask({}) and not install_check.can_ask({"turn_id": "1"})
    monkeypatch.delenv("CLAUDE_CODE_ENTRYPOINT")
    assert not install_check.can_ask({})


def hook(raw, **env):
    r = subprocess.run([sys.executable, "-I", str(HOOK)], input=raw, capture_output=True, text=True, timeout=30,
                       env={**os.environ, **env})
    return r.returncode, r.stdout, r.stderr


@pytest.mark.parametrize("raw", ["", "not json", "[]", "{}", '{"tool_input": null}', '{"tool_input": {"command": 3}}',
                                 '{"tool_input": {"command": "ls -la"}}'])
def test_the_hook_never_fails(raw):
    code, out, err = hook(raw)
    assert code == 0 and err == "" and "permissionDecision" not in out


def test_the_hook_end_to_end_without_network(tmp_path):
    event = json.dumps({"tool_name": "Bash", "cwd": str(tmp_path), "tool_input": {
        "command": "npm i lib --registry https://npm.corp.example"}})
    assert "another registry" in json.loads(hook(event)[1])["hookSpecificOutput"]["additionalContext"]
    assert hook(event, REUSE_FIRST_INSTALL_CHECK="off") == (0, "", "")


def test_the_hook_is_registered():
    entries = json.loads((ROOT / "hooks" / "hooks.json").read_text())["hooks"]["PreToolUse"]
    entry = next(e for e in entries if "install_check.py" in e["hooks"][0]["command"])
    assert entry["matcher"] == "Bash" and entry["hooks"][0]["timeout"] > install_check.DEADLINE
