"""Decides whether a package may come from somewhere other than the public registry, before any name is looked up.

It reads the registry settings of npm, pnpm, yarn, bun, pip, uv, poetry and cargo. From those files it keeps registry
addresses and scopes only. Tokens and passwords are never kept; for npm it notes whether a login exists.
When in doubt the answer is "not public", so a private name stays on this computer.
"""

from __future__ import annotations

import os
import re
import shutil
import sys
from urllib.parse import urlsplit

PUBLIC = {
    "npm": {"registry.npmjs.org", "registry.npmjs.com", "registry.yarnpkg.com", "registry.npmmirror.com"},
    "pypi": {"pypi.org", "pypi.python.org", "files.pythonhosted.org", "download.pytorch.org"},
    "cargo": {"index.crates.io", "crates.io"},
}
MAX_FILE = 1024 * 1024


def _read(path: str) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read(MAX_FILE)
    except (OSError, ValueError):
        return ""


def _parents(folders: list) -> list:
    """The folders and everything above them, nearest first."""
    out: list = []
    for folder in folders:
        for path in (os.path.abspath(folder), os.path.realpath(folder)):
            while path not in out:
                out.append(path)
                path = os.path.dirname(path)
    return out


def _public(ecosystem: str, url) -> bool:
    if not url:
        return False
    try:
        host = (urlsplit(url.strip().strip("'\"").replace("sparse+", "", 1)).hostname or "").lower()
    except ValueError:
        return False
    return host in PUBLIC[ecosystem]


def _setting(line: str) -> tuple:
    key, sep, value = line.partition("=")
    return (key.strip().strip("'\""), value.strip().strip("'\"")) if sep else ("", "")


def _expand(value: str, env: dict):
    """Fill in ${NAME}. None when a name has no value here."""
    for name in re.findall(r"\$\{(\w+)[^}]*\}", value):
        if env.get(name) is None:
            return None
    return re.sub(r"\$\{(\w+)[^}]*\}", lambda m: env[m.group(1)], value)


def _toml(text: str):
    """(section, key, value text) for each `key = value` line. Enough for registry settings, not a TOML parser."""
    section, open_key = "", ""
    for raw in text.splitlines():
        line = raw.strip()
        if open_key:  # the following lines of a list; each is given as a value of its own
            if not line.startswith("#"):
                yield section, open_key, line
            open_key = "" if line.split("#")[0].rstrip().endswith("]") else open_key
        elif line.startswith("["):
            section = line.split("#")[0].strip().strip("[]").strip()
        elif line and not line.startswith("#"):
            key, value = _setting(line)
            if key:
                yield section, key, value
                open_key = key if value.startswith("[") and "]" not in value else ""


def _environment(inst) -> dict:
    return {**os.environ, **inst.env}


class Source:
    """Where one install gets its packages from."""

    def __init__(self, inst):
        self.ecosystem = inst.ecosystem
        self.private_default = False   # an unscoped name may come from a private registry
        self.scopes: dict = {}         # npm scope -> is it public
        self.logged_in = False         # npm: a login for the public registry exists
        self.local: set = set()        # names this project defines itself
        env = _environment(inst)
        getattr(self, "_" + inst.ecosystem)(inst, env, _parents(inst.folders))
        if not inst.folder_known:
            self.private_default = True

    def reason(self, name: str) -> str | None:
        """Why this name must not be looked up, or None when it is safe to ask the public registry."""
        if name in self.local:
            return "it is defined in this project"
        scope = name.split("/")[0] if name.startswith("@") else ""
        if scope in self.scopes:
            return None if self.scopes[scope] else "its scope uses another registry"
        return "it may come from another registry" if self.private_default else None

    # -- npm, pnpm, yarn, bun ----------------------------------------------
    def _npm(self, inst, env, parents):
        home = os.path.expanduser("~")
        lower = {k.lower(): v for k, v in env.items()}
        user = lower.get("npm_config_userconfig") or os.path.join(home, ".npmrc")
        files = [os.path.join(d, ".npmrc") for d in parents] + [user, "/etc/npmrc", "/usr/etc/npmrc",
                 "/usr/local/etc/npmrc", "/opt/homebrew/etc/npmrc", os.path.join(home, ".config", "pnpm", "rc"),
                 os.path.join(home, "Library", "Preferences", "pnpm", "rc")]
        if lower.get("npm_config_globalconfig"):
            files.append(lower["npm_config_globalconfig"])
        npm = shutil.which("npm")
        if npm:
            files.append(os.path.join(os.path.dirname(os.path.dirname(npm)), "etc", "npmrc"))
        if env.get("APPDATA"):
            files.append(os.path.join(env["APPDATA"], "npm", "etc", "npmrc"))
        found = []
        for path in dict.fromkeys(files):
            for line in _read(path).splitlines():
                key, value = _setting(line)
                if key == "registry" or key.endswith(":registry"):
                    found.append((key[:-9] if key != "registry" else "", _expand(value, env)))
                elif key.startswith("//registry.npmjs.org/:_auth"):
                    self.logged_in = True
        if lower.get("npm_token") or lower.get("node_auth_token"):
            self.logged_in = True
        for folder in parents + [home]:
            for line in _read(os.path.join(folder, ".yarnrc")).splitlines():
                m = re.match(r'\s*"?(@[^":\s]+:)?registry"?\s+"?([^"\s]+)', line)
                if m:
                    found.append(((m.group(1) or "")[:-1], m.group(2)))
            found += self._yarnrc_yml(_read(os.path.join(folder, ".yarnrc.yml")), env)
            found += self._pnpm_workspace(_read(os.path.join(folder, "pnpm-workspace.yaml")), env)
            for section, key, value in _toml(_read(os.path.join(folder, "bunfig.toml")) or
                                             _read(os.path.join(folder, ".bunfig.toml"))):
                url = re.search(r"https?://[^\"'\s,}]+", value)
                if section == "install" and key == "registry" or section == "install.registry" and key == "url":
                    found.append(("", url and url.group()))
                elif section == "install.scopes" or section.startswith("install.scopes."):
                    scope = section[15:].strip("\"'") or key
                    if section == "install.scopes" or key == "url":
                        found.append(("@" + scope.lstrip("@"), url and url.group()))
        for name, value in lower.items():
            if name in ("npm_config_registry", "yarn_npm_registry_server", "yarn_registry", "bun_config_registry"):
                found.append(("", value))
            m = re.fullmatch(r"npm_config_(@.+):registry", name)
            if m:
                found.append((m.group(1), value))
        given = None
        for flag, value in inst.options:
            if flag == "--registry":
                given = value or ""
            elif flag.startswith("--@") and flag.endswith(":registry"):
                found.append((flag[2:-9], value))
        for scope, url in found:
            ok = _public("npm", url)
            if scope:
                self.scopes[scope] = self.scopes.get(scope, True) and ok
            elif not ok:
                self.private_default = True
        if given is not None:
            self.private_default = not _public("npm", given)
        for folder in parents:  # workspace members and linked packages
            for package in inst.packages:
                if os.path.islink(os.path.join(folder, "node_modules", *package.name.split("/"))) and \
                        not os.path.realpath(os.path.join(folder, "node_modules", *package.name.split("/"))
                                             ).count("node_modules"):
                    self.local.add(package.name)

    @staticmethod
    def _yarnrc_yml(text: str, env: dict) -> list:
        found, scope, scope_indent = [], "", None
        in_scopes = False
        for line in text.splitlines():
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            indent = len(line) - len(line.lstrip())
            key, _, value = line.strip().partition(":")
            key, value = key.strip("\"'"), value.strip().strip("\"'")
            if indent == 0:
                in_scopes = key == "npmScopes"
                scope, scope_indent = "", None
            elif in_scopes and (scope_indent is None or indent <= scope_indent):
                scope, scope_indent = "@" + key.lstrip("@"), indent
            if key == "npmRegistryServer":
                found.append((scope, _expand(value, env)))
        return found

    @staticmethod
    def _pnpm_workspace(text: str, env: dict) -> list:
        found, inside = [], False
        for line in text.splitlines():
            if line and not line[0].isspace():
                inside = line.startswith("registries:")
                if line.startswith("registry:"):
                    found.append(("", _expand(line.partition(":")[2].strip().strip("\"'"), env)))
            elif inside:
                m = re.match(r"\s+[\"']?(default|@[^\"':]+)[\"']?:\s*(\S+)", line)
                if m:
                    found.append(("" if m.group(1) == "default" else m.group(1),
                                  _expand(m.group(2).strip("\"'"), env)))
        return found

    # -- pip, pipx, uv, poetry ---------------------------------------------
    def _pypi(self, inst, env, parents):
        urls: list = []
        home = os.path.expanduser("~")
        given = [v for f, v in inst.options if f in ("--index-url", "-i", "--default-index")]
        urls += [v for f, v in inst.options if f in ("--extra-index-url", "--index", "--find-links", "-f", "--source")]
        if any(f == "--no-index" for f, _ in inst.options):
            urls.append(None)
        if inst.manager.startswith("pip"):
            for name in ("PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL", "PIP_FIND_LINKS", "PIP_NO_INDEX"):
                if name in env and env[name] != "":
                    urls += (env[name] or "").split() or [None]
            files = [env.get("PIP_CONFIG_FILE") or "", "/etc/pip.conf", "/etc/xdg/pip/pip.conf",
                     os.path.join(env.get("XDG_CONFIG_HOME") or os.path.join(home, ".config"), "pip", "pip.conf"),
                     os.path.join(home, ".pip", "pip.conf"), os.path.join(home, "pip", "pip.ini"),
                     os.path.join(home, "Library", "Application Support", "pip", "pip.conf"),
                     "/Library/Application Support/pip/pip.conf"]
            files += [os.path.join(env[v], "pip", "pip.ini") for v in ("APPDATA", "PROGRAMDATA") if env.get(v)]
            venvs = [env.get("VIRTUAL_ENV") or ""] + [os.path.join(d, n) for d in parents[:4] for n in (".venv", "venv")]
            if re.search(r"[\\/]", inst.program):
                program = os.path.join(inst.folders[0], os.path.expanduser(inst.program))
                venvs.append(os.path.dirname(os.path.dirname(program)))
            files += [os.path.join(v, n) for v in venvs if v for n in ("pip.conf", "pip.ini")]
            for path in dict.fromkeys(f for f in files if f):
                urls += self._pip_conf(_read(path))
        else:
            for name in ("UV_INDEX_URL", "UV_DEFAULT_INDEX", "UV_INDEX", "UV_EXTRA_INDEX_URL", "UV_FIND_LINKS"):
                if name in env and env[name] != "" and inst.manager in ("uv", "uvx"):
                    urls += [u.partition("=")[2] if re.match(r"[\w-]+=", u) else u
                             for u in (env[name] or "").split()] or [None]
            config = env.get("XDG_CONFIG_HOME") or os.path.join(home, ".config")
            files = [os.path.join(d, "uv.toml") for d in parents] + [os.path.join(config, "uv", "uv.toml"),
                     "/etc/uv/uv.toml", env.get("UV_CONFIG_FILE") or ""]
            if env.get("APPDATA"):
                files.append(os.path.join(env["APPDATA"], "uv", "uv.toml"))
            texts = [("", _read(f)) for f in files if f] if inst.manager != "poetry" else []
            texts += [("pyproject", _read(os.path.join(d, "pyproject.toml"))) for d in parents]
            for kind, text in texts:
                urls += self._python_project(kind, text)
        if given:  # the main index is set on the command line; only extra ones can still be private
            urls = [u for u in urls if u is None or not _public("pypi", u)] + given
        self.private_default = any(not _public("pypi", u) for u in urls)

    @staticmethod
    def _pip_conf(text: str) -> list:
        urls, key = [], ""
        for line in text.splitlines():
            if line.lstrip().startswith(("#", ";")) or not line.strip():
                continue
            if line[0].isspace() and key:
                value = line.strip()
            else:
                key, _, value = line.partition("=")
                key, value = key.strip().lower().replace("_", "-"), value.strip()
            if key in ("index-url", "extra-index-url", "find-links"):
                urls += value.split()
            elif key == "no-index" and value.lower() in ("1", "true", "yes", "on"):
                urls.append(None)
        return urls

    def _python_project(self, kind: str, text: str) -> list:
        urls = []
        top = "tool.uv" if kind else ""
        prefix = "tool.uv." if kind else ""
        for section, key, value in _toml(text):
            found = re.findall(r"https?://[^\"'\s,\]}]+", value)
            if section in (top, prefix + "pip") and key in ("index-url", "extra-index-url", "find-links", "index",
                                                            "default-index", "no-index"):
                urls += found or ([None] if re.search(r"[\w$]", value) and value != "false" else [])
            elif section in (prefix + "index", "tool.poetry.source") and key == "url":
                urls += found or [None]
            elif section == prefix + "sources":
                self.local.add(re.sub(r"[-_.]+", "-", key).lower())
        return urls

    # -- cargo --------------------------------------------------------------
    def _cargo(self, inst, env, parents):
        home = env.get("CARGO_HOME") or os.path.join(os.path.expanduser("~"), ".cargo")
        files = [os.path.join(d, ".cargo", n) for d in parents for n in ("config.toml", "config")]
        files += [os.path.join(home, n) for n in ("config.toml", "config")]
        for path in files:
            for section, key, value in _toml(_read(path)):
                if section.startswith("source") and (key.endswith("replace-with") or "replace-with" in value) or \
                        section == "registry" and key == "default" and value != "crates-io":
                    self.private_default = True
        if env.get("CARGO_REGISTRY_DEFAULT", "crates-io") != "crates-io":
            self.private_default = True
        for flag, value in inst.options:
            if flag == "--registry" and value != "crates-io" or flag == "--index" and not _public("cargo", value):
                self.private_default = True


def available_locally(name: str, folders: list) -> bool:
    """npx runs a command that is already in node_modules/.bin (or on PATH) without fetching anything."""
    names = [name] + ([name + ".cmd"] if sys.platform == "win32" else [])
    return any(os.path.exists(os.path.join(d, "node_modules", ".bin", n)) for d in _parents(folders) for n in names)
