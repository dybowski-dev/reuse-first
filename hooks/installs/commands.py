"""Finds package installs in a shell command: which manager, which packages, from which folder, with which flags."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field

from . import shell

MANAGERS = r"npm|npx|pnpm|pnpx|yarn|yarnpkg|bun|bunx|pip[\d.]*|pipx|uv|uvx|poetry|cargo"
MENTIONS = re.compile(rf"(?<![\w-])(?:{MANAGERS})(?:\.exe|\.cmd)?(?![\w-])", re.I)

NPM_NAME = re.compile(r"(?:@[a-z0-9~-][\w.~-]*/)?[a-z0-9~-][\w.~-]*", re.I)
PYPI_NAME = re.compile(r"[a-z0-9](?:[\w.-]*[a-z0-9])?", re.I)
CRATE_NAME = re.compile(r"[a-z][\w-]{0,63}", re.I)
ASSIGN = re.compile(r"([A-Za-z_]\w*)\+?=")


def _set(text: str) -> frozenset:
    return frozenset(text.split())


# Options that take a value in the next word, and options that do not. After an option in neither list, the next word
# could be a value or a package, so it is reported as not checked instead of being sent anywhere.
JS_VALUE = _set("""--registry --prefix -C --workspace -w --tag --loglevel --cache --userconfig --globalconfig --otp
    --omit --include --install-strategy --before --cpu --os --libc --location --script-shell --proxy --https-proxy
    --noproxy --ca --cafile --cert --key --node-options --user-agent --depth --fetch-timeout --fetch-retries --maxsockets
    --save-prefix --access --auth-type --scope --allow-scripts --min-release-age
    --filter -F --dir --store-dir --virtual-store-dir --modules-dir --reporter --config-dir --global-dir
    --global-bin-dir --network-concurrency --child-concurrency --allow-build --save-catalog-name --lockfile-dir
    --cwd --cache-folder --modules-folder --mutex --network-timeout --global-folder --mode --use-yarnrc
    --backend --config -c --concurrent-scripts --cache-dir --trust-policy --linker""")
JS_BOOL = _set("""-D -E -O -P -S -g -f -d -s -q -y -B -T -W -L -p --save --save-dev --save-exact --save-optional
    --save-prod --save-peer --save-bundle --global --force --legacy-peer-deps --strict-peer-deps --silent --quiet
    --verbose --yes --dry-run --package-lock-only --ignore-scripts --prefer-offline --prefer-dedupe --prefer-online
    --offline --foreground-scripts --install-links --workspaces --include-workspace-root --json --audit --fund --dev
    --exact --optional --peer --prod --production --workspace-root --save-workspace-protocol --recursive -r
    --ignore-workspace-root-check --ignore-engines --ignore-platform --ignore-optional --frozen-lockfile
    --non-interactive --tilde --caret --shamefully-hoist --no --trust --only-missing --bun --latest --interactive -i
    --save-catalog --package-lock --bin-links --engine-strict --color --progress --cached --hoist --analyze -a
    --save-text-lockfile --lockfile-only --ignore-pnpmfile --inline-builds --debug --pure-lockfile --flat --har""")
PY_VALUE = _set("""-r --requirement --requirements -c --constraint --constraints -e --editable -t --target --platform
    --python-version --implementation --abi --root --prefix --src --upgrade-strategy -C --config-settings
    --config-setting --global-option --no-binary --only-binary --progress-bar --root-user-action --report -i
    --index-url --extra-index-url -f --find-links --group --python -p --log --keyring-provider --proxy --retries
    --timeout --exists-action --trusted-host --cert --client-cert --cache-dir --use-feature --use-deprecated -d
    --dest -w --wheel-dir --uploaded-prior-to --upgrade-group --build-constraint --index --default-index
    --index-strategy --optional --extra --package --project --directory --config-file --rev --tag --branch --script
    --bounds --marker -m --upgrade-package -P --reinstall-package --resolution --prerelease --fork-strategy
    --exclude-newer --link-mode --override --overrides --excludes --no-build-package --no-binary-package --with
    --with-editable --with-requirements --from --torch-backend --env-file --color --allow-insecure-host --no-group
    --only-group --no-extra --refresh-package --python-platform --suffix --pip-args --spec --backend --source -E
    --extras --platform --python-preference --no-sources-package --no-build-isolation-package --lfs-dir""")
PY_BOOL = _set("""-U -q -v -I -n -h -s --upgrade --user --quiet --verbose --force-reinstall --ignore-installed --pre
    --dry-run --no-deps --no-cache-dir --no-build-isolation --use-pep517 --compile --no-compile --isolated
    --break-system-packages --require-virtualenv --no-input --disable-pip-version-check --require-hashes
    --prefer-binary --no-index --check-build-dependencies --ignore-requires-python --no-warn-conflicts
    --no-warn-script-location --no-clean --debug --no-color --system --dev --raw-sources --no-sync
    --frozen --locked --active --offline --native-tls --system-certs --no-config --no-progress --managed-python
    --refresh --reinstall --exact --strict --force --lfs --workspace --no-workspace --no-cache --lock --allow-prereleases
    -D --ansi --no-ansi --no-interaction --global --include-deps --system-site-packages --preinstall --fetch-missing-python
    --all-extras --all-groups --no-project --no-sources --no-build --no-binary-all --include-apps --show-resolution""")
CARGO_VALUE = _set("""--vers --version --git --branch --tag --rev --path --registry --index --root --features -F --rename
    --package -p --manifest-path --target --profile --bin --example -j --jobs --target-dir --config --color -Z
    --lockfile-path --base --message-format --pkg-url --pkg-fmt --bin-dir --strategies --install-path --targets
    --min-tls-version --github-token --rate-limit --log-level --root-certificates --maximum-resolution-timeout""")
CARGO_BOOL = _set("""--dev --build --optional --no-optional --default-features --no-default-features --public --no-public
    --dry-run -n -q -v -f -y --quiet --verbose --locked --offline --frozen --force --debug --all-features --bins
    --examples --no-track --list --keep-going --ignore-rust-version --timings --no-confirm --no-symlinks --secure
    --no-cleanup --continue-on-failure --disable-telemetry""")
FLAGS = {"npm": (JS_VALUE, JS_BOOL), "pypi": (PY_VALUE, PY_BOOL), "cargo": (CARGO_VALUE, CARGO_BOOL)}
DIR_FLAGS = _set("--prefix -C --dir --cwd --project --directory")

NPM_INSTALL = _set("install i in ins inst insta instal isnt isnta isntal isntall add")
WRAPPERS = {  # program: options that take a value in the next word
    "sudo": _set("-u -g -h -p -C -T -D -R -U -r -t --user --group --chdir"), "doas": _set("-u -C"),
    "env": _set("-u -C --unset --chdir"), "command": _set(""), "builtin": _set(""), "exec": _set("-a"),
    "nohup": _set(""), "nice": _set("-n"), "ionice": _set("-c -n -p"), "time": _set("-f -o"),
    "timeout": _set("-s -k --signal --kill-after"), "stdbuf": _set("-i -o -e"), "setsid": _set(""),
    "corepack": _set(""), "xargs": _set("-I -n -P -L -d -a -s -E"), "caffeinate": _set("-t -w"),
}
KEYWORDS = _set("if then elif else do while until ! { } time")
SHELLS = _set("sh bash zsh dash ksh ash")


@dataclass
class Package:
    ecosystem: str        # npm, pypi or cargo
    name: str
    spec: str = ""        # what follows the name: "@^1.2", "==2.0", "@latest"
    run: bool = False     # npx, uvx and friends: fetched and run at once


@dataclass
class Install:
    manager: str
    ecosystem: str
    packages: list = field(default_factory=list)
    unchecked: list = field(default_factory=list)   # (what, why)
    options: list = field(default_factory=list)     # (option, value or None when not known)
    folders: list = field(default_factory=list)     # where the manager looks for its settings
    env: dict = field(default_factory=dict)         # NAME: value, or None when not known
    program: str = ""
    folder_known: bool = True


class _State:
    def __init__(self, cwd: str):
        self.cwd = cwd
        self.seen = [cwd]     # every folder so far: a `cd` in a subshell or after || may not hold for what follows
        self.known = True
        self.env: dict = {}
        self.found: list = []


def find(text: str, cwd: str) -> list:
    """Every install of a named package in the command text."""
    state = _State(cwd)
    _walk(shell.read(text), state, 0)
    return state.found


def _walk(commands: list, state: _State, depth: int) -> None:
    for command in commands:
        _command(list(command.words), command.stdin, state, depth)


def _assign(word, state: _State) -> bool:
    m = ASSIGN.match(word.text)
    if not m:
        return False
    state.env[m.group(1)] = None if word.dynamic else word.text[m.end():]
    return True


def _program(word) -> str:
    name = re.split(r"[\\/]", word.text)[-1].lower()
    return re.sub(r"\.(exe|cmd|bat)$", "", name)


def _command(words: list, stdin: str, state: _State, depth: int) -> None:
    piped = False
    while words:
        if words[0].text in KEYWORDS or _assign(words[0], state):
            words = words[1:]
            continue
        name = _program(words[0])
        if name not in WRAPPERS:
            break
        values = WRAPPERS[name]
        piped = piped or name == "xargs"
        words = words[1:]
        while words and words[0].text.startswith("-"):
            flag = words[0].text
            words = words[2:] if flag in values else words[1:]
            if flag == "--":
                break
        if name == "timeout":
            words = words[1:]
    if not words:
        return
    name, args = _program(words[0]), words[1:]
    if name in ("export", "declare", "typeset", "local", "readonly"):
        for word in args:
            _assign(word, state)
    elif name in ("cd", "pushd"):
        target = next((w for w in args if not w.text.startswith("-") or w.text == "-"), None)
        if target is None:
            state.cwd, state.known = os.path.expanduser("~"), True
        elif target.dynamic or target.text == "-":
            state.known = False
        else:
            state.cwd = os.path.join(state.cwd, os.path.expanduser(target.text))
            state.seen.append(state.cwd)
    elif name in SHELLS and depth < 5:
        for i, word in enumerate(args):
            if re.fullmatch(r"-[a-z]*c", word.text) and i + 1 < len(args):
                return _walk(shell.read(args[i + 1].text), state, depth + 1)
        if stdin and all(w.text.startswith("-") for w in args):
            _walk(shell.read(stdin), state, depth + 1)
    elif name == "eval" and depth < 5:
        _walk(shell.read(" ".join(w.text for w in args)), state, depth + 1)
    else:
        if re.fullmatch(r"python[\d.]*|py|pypy[\d.]*", name):
            at = next((i for i, w in enumerate(args) if w.text == "-m"), None)
            if at is None or at + 1 >= len(args) or any(not w.text.startswith("-") for w in args[:at]):
                return
            name, args = args[at + 1].text, args[at + 2:]
        plan = _plan(name, args)
        if plan:
            _collect(words[0].text, name, piped, plan, state)


def _split_globals(args: list, ecosystem: str) -> tuple:
    """Options before the subcommand, and the rest."""
    values, _ = FLAGS[ecosystem]
    i = 0
    while i < len(args) and args[i].text.startswith("-"):
        i += 2 if args[i].text in values else 1
    return args[:i], args[i:]


def _plan(name: str, args: list):
    """(ecosystem, options before the subcommand, remaining words, mode). None when nothing named is installed.

    Modes: add (all words are packages), run (only the first word is), create (npm create X -> create-X), with (only
    the values of --with are), inject (pipx: the first word is an environment).
    """
    if name in ("npx", "pnpx", "bunx"):
        return "npm", [], args, "run"
    if name == "uvx":
        return "pypi", [], args, "run"
    if name in ("npm", "pnpm", "yarn", "yarnpkg", "bun"):
        before, rest = _split_globals(args, "npm")
        if name.startswith("yarn") and rest and rest[0].text == "workspace":
            rest = rest[2:]
        if name.startswith("yarn") and rest and rest[0].text == "global":
            rest = rest[1:]
        sub, tail = (rest[0].text, rest[1:]) if rest else ("", [])
        if sub in (_set("add") if name.startswith("yarn") else NPM_INSTALL | {"a"} if name == "bun" else NPM_INSTALL):
            return "npm", before, tail, "add"
        if sub in ("exec", "x", "dlx") and (name, sub) not in (("pnpm", "exec"), ("yarn", "exec"), ("bun", "exec")):
            return "npm", before, tail, "run"
        if sub in ("create", "init", "innit") and not (name in ("yarn", "bun") and sub != "create"):
            return "npm", before, tail, "create"
        return None
    if re.fullmatch(r"pip[\d.]*", name):
        before, rest = _split_globals(args, "pypi")
        if rest and rest[0].text in ("install", "download", "wheel"):
            return "pypi", before, rest[1:], "add"
        return None
    if name in ("pipx", "poetry", "uv"):
        before, rest = _split_globals(args, "pypi")
        first = rest[0].text if rest else ""
        second = rest[1].text if len(rest) > 1 else ""
        if name == "uv":
            table = {("add", ""): (1, "add"), ("pip", "install"): (2, "add"), ("tool", "install"): (2, "add"),
                     ("tool", "run"): (2, "run"), ("run", ""): (1, "with")}
            skip, mode = table.get((first, second)) or table.get((first, "")) or (0, "")
        elif name == "pipx":
            skip, mode = {"install": (1, "add"), "run": (1, "run"), "inject": (1, "inject")}.get(first, (0, ""))
        else:
            skip, mode = (1, "add") if first == "add" else (0, "")
        return ("pypi", before, rest[skip:], mode) if mode else None
    if name == "cargo":
        if args and args[0].text.startswith("+"):
            args = args[1:]
        before, rest = _split_globals(args, "cargo")
        if rest and rest[0].text in ("add", "install", "binstall"):
            return "cargo", before, rest[1:], "add"
    return None


def _collect(program: str, manager: str, piped: bool, plan: tuple, state: _State) -> None:
    ecosystem, before, args, mode = plan
    values, bools = FLAGS[ecosystem]
    if mode == "run" and ecosystem == "npm":
        values = values | {"-p", "--package", "--call"}
        bools = bools - {"-p"}
    if manager == "pnpm":  # -w is --workspace-root here, not npm's --workspace NAME
        values, bools = values - {"-w", "--workspace"}, bools | {"-w", "--workspace"}
    if manager == "poetry":
        values, bools = values - {"-e", "--editable"}, bools | {"-e"}
    inst = Install(manager, ecosystem, program=program, env=dict(state.env), folder_known=state.known,
                   folders=list(dict.fromkeys([state.cwd] + state.seen)))
    named: list = []       # words that are package requirements
    explicit = False       # npx -p PKG CMD, uvx --from PKG CMD: the command word is not a package
    operands = 0
    items, i, options_over = before + args, 0, False
    while i < len(items):
        word = items[i]
        text = word.text
        i += 1
        if text == "--" and not options_over:
            options_over = True
            continue
        if text.startswith("-") and len(text) > 1 and not options_over:
            flag, eq, value = text.partition("=")
            dynamic = word.dynamic
            known = flag in values
            if known and not eq:
                if i >= len(items):
                    break
                value, dynamic = items[i].text, items[i].dynamic
                i += 1
            elif not known and not eq:
                short = re.fullmatch(r"-[A-Za-z]{2,}", text)
                if not known and "-" + text[1:2] in values and not text.startswith("--"):
                    flag, value, known = text[:2], text[2:], True     # -rfile, -ihttps://...
                elif not (text in bools or text.startswith("--no-") or
                          (short and all("-" + ch in bools for ch in text[1:]))):
                    if i < len(items) and not items[i].text.startswith("-"):
                        inst.unchecked.append((items[i].text if not items[i].dynamic else "one argument",
                                               f"it follows {text}, an option this check does not know"))
                        i += 1
                        operands += 1
                    continue
            inst.options.append((flag, None if dynamic else value))
            if flag in DIR_FLAGS and value and not (manager.startswith("pip") and flag in ("-C", "--prefix")):
                if dynamic:
                    inst.folder_known = False
                else:
                    inst.folders.append(os.path.join(state.cwd, os.path.expanduser(value)))
            if flag == "--manifest-path" and value:
                inst.folders.append(os.path.join(state.cwd, os.path.dirname(value)))
            if (flag in ("-p", "--package") and ecosystem == "npm" and mode == "run") or \
                    (flag in ("--from", "--spec") and ecosystem == "pypi"):
                named.append(shell.Word(value, dynamic))
                explicit = True
            elif flag == "--with" and ecosystem == "pypi":
                named += [shell.Word(v, dynamic) for v in re.split(r",(?=\s*[A-Za-z])", value)]
            continue
        operands += 1
        if mode == "with":
            break
        if mode == "inject" and operands == 1:
            continue
        if mode in ("run", "create"):
            if not explicit:
                named.append(word)
            break
        named.append(word)
    if mode == "run" and explicit:
        named = [w for w in named if w.text or w.dynamic]
    flags = {f for f, _ in inst.options}
    for word in named:
        if word.dynamic:
            inst.unchecked.append(("one package", "its name comes from a variable or another command"))
            continue
        parsed = PARSERS[ecosystem](word.text.strip(), manager)
        if isinstance(parsed, str):
            inst.unchecked.append((word.text, parsed))
            continue
        name, spec = parsed
        if mode == "create":
            name, spec = _create_name(name), spec
        inst.packages.append(Package(ecosystem, name, spec, mode == "run"))
    if piped:
        inst.unchecked.append(("the packages from xargs", "their names come from another command"))
    if ecosystem == "cargo":
        if flags & {"--git", "--path"}:
            inst.unchecked += [(p.name, "it comes from a git repository or a local folder") for p in inst.packages]
            inst.packages = []
        version = next((v for f, v in inst.options if f in ("--vers", "--version")), None)
        if version and len(inst.packages) == 1:
            exact = manager == "cargo" and re.fullmatch(r"\d+\.\d+\.\d+\S*", version)
            inst.packages[0].spec = "@=" + version if exact else "@" + version
    if ecosystem == "pypi" and flags & {"--git", "--workspace"} or ecosystem == "npm" and mode == "add" and \
            manager == "pnpm" and any(f == "--workspace" for f in flags):
        inst.unchecked += [(p.name, "it comes from this workspace or a git repository") for p in inst.packages]
        inst.packages = []
    if mode == "run" and ecosystem == "npm" and flags & {"--no-install", "--no"}:
        inst.packages = []
    if inst.packages or inst.unchecked:
        state.found.append(inst)


def _create_name(name: str) -> str:
    scope, slash, rest = name.partition("/") if name.startswith("@") else ("", "", name)
    if scope and not slash:
        return scope + "/create"
    rest = rest if rest.startswith("create-") else "create-" + rest
    return scope + slash + rest


ELSEWHERE = "it comes from a local path, a URL or a git repository"
UNREADABLE = "it does not look like a package name"


def _npm(text: str, manager: str):
    at = text.find("@", 1)
    name, spec = (text, "") if at < 0 else (text[:at], text[at:])
    if spec.startswith("@npm:"):  # alias@npm:real@1.0
        return _npm(spec[5:], manager)
    if ":" in text or text.startswith((".", "/", "~", "\\")) or re.search(r"\.(tgz|tar|tar\.gz)$", text):
        return ELSEWHERE
    if "/" in name and not name.startswith("@"):
        return ELSEWHERE  # user/repository on GitHub
    if name.startswith("@") and "/" not in name:  # npm create @scope
        return (name, spec) if re.fullmatch(r"@[\w.~-]+", name) else UNREADABLE
    return (name, spec) if NPM_NAME.fullmatch(name) and len(name) <= 214 else UNREADABLE


def _pypi(text: str, manager: str):
    text = text.split(";")[0].strip()
    if "://" in text or text.startswith((".", "/", "~", "\\", "git+", "file:")) or \
            re.search(r"\.(whl|zip|tar\.gz|tgz|toml|txt)$", text, re.I) or \
            re.match(r"[^=<>!~^@\[ ]*[\\/]", text):
        return ELSEWHERE
    m = re.match(r"([A-Za-z0-9][\w.-]*)\s*(?:\[[^\]]*\])?\s*(.*)$", text, re.S)
    if not m or not PYPI_NAME.fullmatch(m.group(1)):
        return UNREADABLE
    name = re.sub(r"[-_.]+", "-", m.group(1)).lower()
    spec = m.group(2).strip()
    if spec and spec[0] not in "=<>!~^@(":
        return UNREADABLE
    return name, spec.strip("()")


def _cargo(text: str, manager: str):
    name, at, spec = text.partition("@")
    if "/" in name or "\\" in name or name.startswith("."):
        return ELSEWHERE
    return (name, at + spec) if CRATE_NAME.fullmatch(name) else UNREADABLE


PARSERS = {"npm": _npm, "pypi": _pypi, "cargo": _cargo}
