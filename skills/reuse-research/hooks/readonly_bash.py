#!/usr/bin/env python3
"""PreToolUse validator for the reuse-researcher agent's Bash tool.

Allowlist, fail-closed. Every pipeline segment must start with a known read-only command. Commands that have any
option able to execute or write are checked flag by flag against a list of allowed options: an option that is not
listed, an attached value (`-oFILE`), a bundle (`-iO./x`) or an abbreviation (`--open-files-in-pa`) is denied.
Also denied: installs, builds, tests, interpreters, network downloaders, shell expansion that could turn into an
option (command substitution, unknown `$VAR`, brace expansion, a word that starts with a glob), output redirection and
writes outside /tmp. Plain values set at the start of a command (`R=/path; python3 "$R" ...`) are filled in first, and
the filled-in command is what gets checked. It is a guard rail for an agent, not a sandbox: tools allowed here can still read any file the
user can read, except paths that name or resolve to credentials.

Read/Grep/Glob calls get only the secret-path check.

Protocol: JSON on stdin; prints a PreToolUse deny decision on stdout and exits 0, or exits 0 silently to allow.
"""

from __future__ import annotations

import glob
import json
import os
import re
import sys
from typing import NamedTuple

HERE = os.path.dirname(os.path.realpath(__file__))
AUDIT_CLI = os.path.realpath(os.path.join(HERE, "..", "scripts", "reuse_intel.py"))
# approve-decision and record-verification are missing on purpose: only the main session, after the user agrees.
CLI_RESEARCH = {"repo-audit", "package-audit", "package-lookup", "audit-batch", "validate-decision", "save-decision",
                "patch-decision", "recheck-decision", "doctor", "find", "check", "draft", "decisions", "report"}

# No option of these, in GNU, BSD or busybox builds, executes a program or writes a file.
FREE = {"ls", "cat", "head", "tail", "wc", "stat", "realpath", "readlink", "dirname", "basename", "pwd", "echo",
        "printf", "test", "[", "true", "false", "cd", "tr", "cut", "column", "diff", "cmp", "sha256sum", "sha512sum",
        "sha1sum", "md5sum", "which", "type", "grep", "egrep", "fgrep", "nl", "comm", "fold", "od", "strings", "du",
        "jq"}


class Spec(NamedTuple):
    short: str = ""          # boolean short options, bundle-able
    short_val: str = ""      # short options that take a value (attached or the next word)
    short_opt: str = ""      # short options with an optional value, attached only
    long: frozenset = frozenset()      # long options without a value, spelled in full
    long_val: frozenset = frozenset()  # long options with a value (`--x=v` or `--x v`)
    long_opt: frozenset = frozenset()  # long options with an optional value, `--x=v` only
    max_pos: int | None = None         # most operands (uniq IN OUT writes OUT)


def _spec(short="", short_val="", short_opt="", long=(), long_val=(), long_opt=(), max_pos=None) -> Spec:
    return Spec(short, short_val, short_opt, frozenset(long), frozenset(long_val), frozenset(long_opt), max_pos)


SPECS = {
    "sort": _spec("bdfghiMnRrsuVcCz", "ktS", long=(
        "--ignore-leading-blanks", "--dictionary-order", "--ignore-case", "--general-numeric-sort",
        "--ignore-nonprinting", "--month-sort", "--human-numeric-sort", "--numeric-sort", "--random-sort",
        "--reverse", "--version-sort", "--stable", "--unique", "--zero-terminated", "--debug"),
        long_val=("--key", "--field-separator", "--buffer-size", "--sort", "--parallel"), long_opt=("--check",)),
    "uniq": _spec("cdDiuz", "fsw", long=("--count", "--repeated", "--ignore-case", "--unique", "--zero-terminated"),
                  long_val=("--skip-fields", "--skip-chars", "--check-chars"),
                  long_opt=("--all-repeated", "--group"), max_pos=1),
    "base64": _spec("di", "w", long=("--decode", "--ignore-garbage"), long_val=("--wrap",), max_pos=1),
    "date": _spec("uR", "dr", "I", long=("--utc", "--universal", "--rfc-email"), long_val=("--date", "--reference"),
                  long_opt=("--iso-8601", "--rfc-3339")),
    "file": _spec("bEhikLNn0rs", "mfFeP", long=(
        "--brief", "--mime", "--mime-type", "--mime-encoding", "--extension", "--apple", "--keep-going",
        "--dereference", "--no-dereference", "--no-pad", "--no-buffer", "--print0", "--raw", "--special-files"),
        long_val=("--magic-file", "--files-from", "--separator", "--exclude", "--exclude-quiet", "--parameter")),
    "zcat": _spec("fqv", long=("--force", "--quiet", "--verbose")),
    "rg": _spec("bcFHhIiLlNnoPpqSsUuVvwx0.", "ABCdEefgjMmrTt", long=(
        "--files", "--files-with-matches", "--files-without-match", "--count", "--count-matches", "--fixed-strings",
        "--ignore-case", "--smart-case", "--case-sensitive", "--word-regexp", "--line-regexp", "--invert-match",
        "--line-number", "--no-line-number", "--only-matching", "--with-filename", "--no-filename", "--no-heading",
        "--heading", "--hidden", "--no-ignore", "--no-ignore-vcs", "--no-ignore-dot", "--no-ignore-parent",
        "--no-ignore-global", "--no-ignore-exclude", "--follow", "--multiline", "--multiline-dotall", "--pcre2",
        "--json", "--vimgrep", "--stats", "--trim", "--null", "--null-data", "--quiet", "--text", "--binary",
        "--unrestricted", "--type-list", "--no-messages", "--one-file-system", "--column", "--byte-offset",
        "--pretty", "--passthru", "--no-config", "--crlf", "--max-columns-preview", "--no-unicode", "--version",
        "--help"), long_val=(
        "--regexp", "--file", "--glob", "--iglob", "--type", "--type-not", "--type-add", "--max-count",
        "--max-depth", "--max-filesize", "--max-columns", "--context", "--after-context", "--before-context",
        "--replace", "--encoding", "--threads", "--sort", "--sortr", "--color", "--colors", "--context-separator",
        "--field-match-separator", "--path-separator", "--engine", "--ignore-file")),
}
NPM_READ = {"view", "info", "show", "v", "search", "ls", "list", "outdated", "explain", "why"}
NPM_SPEC = _spec("galp", long=("--json", "--long", "--all", "--parseable", "--global", "--production", "--offline",
                               "--prefer-online", "--prefer-offline", "--no-color", "--no-unicode", "--silent",
                               "--quiet"),
                 long_val=("--depth", "--registry", "--omit", "--include", "--workspace", "--searchlimit",
                           "--searchopts", "--loglevel"))
PIP_READ = {"show", "list", "index", "inspect"}
PIP_SPEC = _spec("vqfe", "i", long=(
    "--verbose", "--quiet", "--files", "--outdated", "--uptodate", "--not-required", "--pre", "--local", "--user",
    "--editable", "--exclude-editable", "--include-editable", "--disable-pip-version-check", "--no-color",
    "--isolated", "--no-index", "--json"), long_val=(
    "--format", "--index-url", "--extra-index-url", "--path", "--exclude", "--python-version", "--platform",
    "--implementation", "--abi"))

FIND_BOOL = {"-print", "-print0", "-ls", "-prune", "-quit", "-true", "-false", "-not", "-a", "-and", "-o", "-or",
             "-empty", "-readable", "-writable", "-executable", "-nouser", "-nogroup", "-depth", "-xdev", "-mount",
             "-follow", "-noleaf", "-daystart", "-ignore_readdir_race", "-noignore_readdir_race", "-H", "-L", "-P"}
FIND_VAL = {"-name", "-iname", "-path", "-ipath", "-wholename", "-iwholename", "-regex", "-iregex", "-regextype",
            "-type", "-xtype", "-size", "-mtime", "-mmin", "-atime", "-amin", "-ctime", "-cmin", "-newer", "-anewer",
            "-cnewer", "-perm", "-user", "-group", "-uid", "-gid", "-links", "-inum", "-samefile", "-lname",
            "-ilname", "-maxdepth", "-mindepth", "-used", "-fstype", "-printf", "-D"}

GIT_READ = {"log", "show", "ls-files", "ls-tree", "grep", "blame", "rev-parse", "status", "diff", "describe",
            "cat-file", "shortlog", "for-each-ref", "rev-list", "name-rev", "show-ref", "count-objects", "version"}
GIT_TMP_WRITE = {"fetch", "checkout", "switch", "sparse-checkout", "worktree"}
# Long options that execute or write, in any allowed subcommand; git accepts any unique prefix, so a prefix is denied.
GIT_DANGER_LONG = ("--output", "--exec", "--open-files-in-pager", "--upload-pack", "--receive-pack", "--config",
                   "--template", "--ext-diff", "--textconv", "--filters", "--recurse-submodules",
                   "--separate-git-dir", "--pathspec-from-file")
GIT_SAFE_EXACT = {"--text", "--filter", "--or", "--contents", "--exclude", "--reverse"}
GIT_CLONE = _spec("qn", "b", long=("--quiet", "--no-checkout", "--single-branch", "--no-tags", "--sparse",
                                   "--no-recurse-submodules"),
                  long_val=("--depth", "--filter", "--branch", "--shallow-since", "--origin"))
GIT_C_OK = {"core.hooksPath=/dev/null", "advice.detachedHead=false", "color.ui=never"}
GH_READ = {("search",), ("repo", "view"), ("release", "list"), ("release", "view"), ("issue", "list"),
           ("issue", "view"), ("pr", "list"), ("pr", "view"), ("api",)}
GH_DENY_LONG = {"--field", "--raw-field", "--method", "--input", "--web", "--hostname"}
GH_DENY_SHORT = set("fFXw")

ALLOWED_VARS = {"HOME", "TMPDIR", "PWD", "CLAUDE_PROJECT_DIR", "CLAUDE_PLUGIN_ROOT", "CLAUDE_SKILL_DIR"}
ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
# Names a command may set for itself. A short list on purpose: other names can steer the shell or a program it starts
# (PATH, IFS, GIT_*, and in zsh also `path` or `NULLCMD`).
LOCAL_VAR = r"(?:[A-Za-z][0-9]?|CLI|TOOL|SCRIPT|ROOT|DIR|REPO|SRC|BASE|SKILL|PKG)"
_VREF = r"\$(?:[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*\})"
LEADING_ASSIGN = re.compile(
    rf"[ \t\n]*({LOCAL_VAR})=(?:\"((?:[\w@%+:,./ -]|{_VREF})+)\"|'([\w@%+:,./ -]+)'|((?:~(?=/))?(?:[\w@%+:,./-]|{_VREF})+)|)"
    r"[ \t]*(?:;(?!;)|&&|\n)", re.ASCII)
LEADING_CD = re.compile(r"[ \t\n]*cd[ \t]+((?:~(?=/))?[\w@%+:,./-]+)[ \t]*(?:;(?!;)|&&|\n)", re.ASCII)
FOR_LOOP = re.compile(r"(?:^|[;&|\n])\s*(?:for\s+\w+\s+in|while|until)\s")
SAFE_VALUE = re.compile(r"[\w@%+:,./ -]+", re.ASCII)
LOOP_HINT = ("loops and conditions are not allowed. The audit CLI takes many names at once: check npm:a npm:b owner/repo. "
             "For other commands, send one call per item in the same turn")
LOOPS = {"for", "while", "until", "do", "done", "xargs", "if", "then"}
SEPARATORS = {";", "&&", "||", "|", "|&", "\n", "(", ")"}
OUT_REDIRECTS = {">", ">>", "&>", "&>>", ">|", ">&"}
OPS = sorted([";;", "&&", "||", "|&", ";", "&", "|", "(", ")", "<<<", "<<-", "<<", "<>", "<&", "<", ">>", ">&",
              ">|", ">", "&>>", "&>"], key=len, reverse=True)
BRACE = re.compile(r"\{[^{}\0]*(,|\.\.)[^{}\0]*\}")
GLOB = re.compile(r"[*?[]")
WINDOWS = os.name == "nt"
if WINDOWS:
    os.environ.setdefault("HOME", os.path.expanduser("~"))  # Git Bash sets it for the command


def _native(path: str) -> str:
    """On Windows the commands run in Git Bash, where /c/x is C:/x and /tmp is the user's temporary folder."""
    if not WINDOWS:
        return path
    path = path.replace("\\", "/")
    if re.match(r"/[A-Za-z](/|$)", path):
        return f"{path[1]}:/{path[3:]}"
    if re.match(r"/tmp(/|$)", path):  # noqa: S108
        return os.environ.get("TEMP", "C:/Windows/Temp").replace("\\", "/") + path[4:]
    return path


def _norm(path: str) -> str:
    """One spelling per path, for comparing: on Windows lower case with forward slashes."""
    return os.path.normcase(path).replace("\\", "/") if WINDOWS else path


def _real(path: str) -> str:
    return _norm(os.path.realpath(path))


# Path-prefix check for where clones may land; no temp file is created here. /tmp is a link on macOS.
TMP_PREFIXES = tuple(_real(_native(p)) + "/" for p in ("/tmp", os.environ.get("TMPDIR") or "/tmp"))  # noqa: S108

# Research never needs credentials; refusing them blunts prompt-injection exfiltration.
SECRET_PATH = re.compile(r"(^|/)(\.ssh|\.gnupg|\.aws|\.azure|\.kube|\.docker|\.password-store|secrets?)(/|$)|"
                         r"(^|/)\.(env|netrc|npmrc|pypirc|git-credentials)(\.[\w.-]+)?$|(^|/)[\w.-]+\.env$|"
                         r"(^|/)(id_(rsa|dsa|ecdsa|ed25519)[^/]*|credentials(\.json)?|secrets?\.(ya?ml|json|toml)|"
                         r"hosts\.yml|\.credentials\.json)$|\.(pem|key|p12|pfx|kdbx)$|"
                         r"^/proc/(self|thread-self|\d+)/(environ|cmdline|mem)$",
                         # .SSH and .ssh are the same folder on Windows and usually on macOS
                         re.IGNORECASE if WINDOWS or sys.platform == "darwin" else 0)


class Deny(Exception):
    pass


class Tok(NamedTuple):
    text: str
    op: bool
    shadow: str  # the word with every quoted or escaped character replaced by NUL: what the shell still expands


def leading_vars(cmd: str, base: str) -> tuple[dict[str, str], str]:
    """Read the plain assignments a command starts with, before or after `cd /existing/folder`. Returns their values
    and the command without them. Nothing can skip or change them: they come first, cannot fail, and hold no
    substitution, quote, glob or `=`. Anything else is left in place, and the normal rules deny it."""
    found: dict[str, str] = {}
    cds = ""
    while True:
        m = LEADING_CD.match(cmd)
        if m:
            folder = _native(os.path.expanduser(m.group(1)))
            # After a failed `cd X &&` the assignments would not run, so the folder has to be there.
            if not (os.path.isabs(folder) and os.path.isdir(folder) and os.access(folder, os.X_OK)):
                return found, cds + cmd
            base = os.path.normpath(folder)
            cds, cmd = cds + m.group(), cmd[m.end():]
            continue
        m = LEADING_ASSIGN.match(cmd)
        if not m:
            return found, cds + cmd
        name, dq, sq, bare = m.groups()
        value = sq or dq or bare or ""
        if sq is None:
            known = {**{k: _native(os.environ[k]) for k in ALLOWED_VARS if k in os.environ}, "PWD": base, **found}
            value = re.sub(_VREF, lambda ref, known=known: known.get(ref.group().strip("${}"), "$"), value)
        if bare and bare.startswith("~"):
            value = _native(os.path.expanduser("~")) + value[1:]
        if value and not SAFE_VALUE.fullmatch(value):
            return found, cds + cmd
        found[name] = value
        cmd = cmd[m.end():]


def _dollar(cmd: str, j: int, in_dq: bool, local: dict[str, str]) -> tuple[str, int] | None:
    """cmd[j] is `$`. Returns the value and length of a variable the command set itself, or None for a literal `$` and
    the few variables that expand to an absolute path. Denies the rest."""
    nxt = cmd[j + 1] if j + 1 < len(cmd) else ""
    if nxt == "{" or re.match(r"[A-Za-z_]", nxt):
        m = re.match(r"\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))", cmd[j:])
        name = m and (m.group(1) or m.group(2))
        if m and name in local:
            if not in_dq and cmd[j + m.end():j + m.end() + 1] == "[":
                raise Deny(f"write \"{m.group()}\" in double quotes")  # zsh would read a subscript
            if not local[name].strip():
                raise Deny(f"{m.group()} is empty; write the value out")
            return local[name], m.end()
        if name in ALLOWED_VARS:
            return None
        raise Deny(f"shell expansion {cmd[j:j + 24].split()[0]!r} is not allowed; write the value out, or set a plain "
                   "value at the very start: R=/some/path; ls \"$R\" (names: one letter, or CLI, DIR, REPO, ROOT)")
    if nxt and (nxt in "(0123456789@*#?$!-_" or (not in_dq and nxt in "'\"")):
        raise Deny(f"shell expansion {cmd[j:j + 2]!r} is not allowed (command substitution, special parameters "
                   "and $'...' quoting); run commands separately and write values out")
    return None


def lex(cmd: str, local: dict[str, str] | None = None) -> tuple[list[Tok], str | None]:
    """Split a command line the way the shell does, keeping what was quoted. Returns the tokens and the body of the
    one allowed heredoc (None without one). Quoted or escaped operators stay words, so `\\(` is an argument."""
    local = local or {}
    toks: list[Tok] = []
    buf: list[str] = []
    shadow: list[str] = []
    word = False
    tag: str | None = None
    strip_tabs = False
    i, n = 0, len(cmd)

    def flush():
        nonlocal buf, shadow, word
        if word:
            toks.append(Tok("".join(buf), False, "".join(shadow)))
        buf, shadow, word = [], [], False

    while i < n:
        c = cmd[i]
        if c == "'":
            j = cmd.find("'", i + 1)
            if j < 0:
                raise Deny("could not parse the command (unterminated quote)")
            buf.append(cmd[i + 1:j])
            shadow.append("\0" * (j - i - 1))
            word, i = True, j + 1
            continue
        if c == '"':
            j, word = i + 1, True
            while True:
                if j >= n:
                    raise Deny("could not parse the command (unterminated quote)")
                d = cmd[j]
                if d == '"':
                    break
                if d == "\\" and j + 1 < n and cmd[j + 1] in '"\\$`\n':
                    if cmd[j + 1] != "\n":
                        buf.append(cmd[j + 1])
                        shadow.append("\0")
                    j += 2
                    continue
                if d == "`":
                    raise Deny("backticks are not allowed; run commands separately")
                var = _dollar(cmd, j, True, local) if d == "$" else None
                if var:
                    buf.append(var[0])
                    shadow.append("\0" * len(var[0]))
                    j += var[1]
                    continue
                buf.append(d)
                shadow.append("\0")
                j += 1
            i = j + 1
            continue
        if c == "\\":
            if i + 1 < n and cmd[i + 1] == "\n":
                i += 2
                continue
            buf.append(cmd[i + 1] if i + 1 < n else "\\")
            shadow.append("\0")
            word, i = True, i + 2
            continue
        if c == "`":
            raise Deny("backticks are not allowed; run commands separately")
        if c in " \t\r":
            flush()
            i += 1
            continue
        if c == "\n":
            flush()
            if tag is not None:
                lines = cmd[i + 1:].split("\n")
                k = next((n_ for n_, ln in enumerate(lines) if (ln.lstrip("\t") if strip_tabs else ln) == tag), None)
                if k is None:
                    raise Deny(f"heredoc must end with its tag line `{tag}`")
                if "\n".join(lines[k + 1:]).strip():
                    raise Deny("nothing may follow the heredoc's closing tag; send further commands separately")
                return toks, "\n".join(lines[:k])
            toks.append(Tok("\n", True, "\n"))
            i += 1
            continue
        if c in ";&|()<>":
            flush()
            op = next(o for o in OPS if cmd.startswith(o, i))
            toks.append(Tok(op, True, op))
            i += len(op)
            if op in ("<<", "<<-"):
                if tag is not None:
                    raise Deny("only one heredoc is allowed")
                m = re.match(r"[ \t]*(?:'([A-Za-z_][A-Za-z0-9_]*)'|\"([A-Za-z_][A-Za-z0-9_]*)\")(?=[\s;&|()<>]|$)",
                             cmd[i:])
                if not m:
                    raise Deny("heredocs are allowed only as `<<'TAG'` (quoted, so nothing in the body expands), "
                               "feeding the audit CLI")
                tag, strip_tabs = m.group(1) or m.group(2), op == "<<-"
                i += m.end()
            continue
        var = _dollar(cmd, i, False, local) if c == "$" else None
        if var:
            for k, part in enumerate(var[0].split(" ")):  # unquoted, so the shell splits it at spaces
                if k:
                    flush()
                if part:
                    buf.append(part)
                    shadow.append(part)
                    word = True
            i += var[1]
            continue
        buf.append(c)
        shadow.append(c)
        word = True
        i += 1
    flush()
    if tag is not None:
        raise Deny("a heredoc needs its body on the following lines, ending with the tag line")
    return toks, None


def under_tmp(path: str) -> bool:
    real = _real(_expand(path))
    return any((real + "/").startswith(p) for p in TMP_PREFIXES)


def _expand(word: str) -> str:
    return _native(os.path.expanduser(os.path.expandvars(word)))


def check_secret(word: str, base: str | None = None, shadow: str | None = None) -> None:
    """Deny a word that names a credential file, or (with base) a path that resolves to one through a symlink."""
    w = word.strip("'\"") if shadow is None else word
    parts = [w]
    if "=" in w:
        parts.append(w.split("=", 1)[1])
    if w.startswith("-") and not w.startswith("--") and len(w) > 2:
        parts.append(w[2:])
    for k, part in enumerate(parts):
        if not part:
            continue
        p = _expand(part)
        if WINDOWS and "\\" in part and not re.match(r"[~$]|[A-Za-z]:|\\\\", part) and \
                not os.path.lexists(os.path.join(base or ".", p)):
            p = part  # a search pattern such as process\.env, not a path
        if SECRET_PATH.search(p):
            raise Deny(f"{word} looks like a credential or secret file; research does not read secrets")
        if base is None:
            continue
        full = os.path.join(base, p)
        targets = glob.glob(full)[:256] if k == 0 and shadow and GLOB.search(shadow) else [full]
        for t in targets:
            if os.path.islink(t) or os.path.lexists(t):
                real = _real(t)
                if real != _norm(os.path.abspath(t)) and SECRET_PATH.search(real):
                    raise Deny(f"{word} resolves to {real}, a credential or secret file; research does not read "
                               "secrets")


def parse_opts(cmd: str, args: list[str], sp: Spec) -> list[str]:
    """Check every option against the spec (GNU-style: options may follow operands) and return the operands."""
    pos: list[str] = []
    i = 0
    while i < len(args):
        a = args[i]
        i += 1
        if a == "--":
            pos.extend(args[i:])
            break
        if a.startswith("--"):
            name, eq, _ = a.partition("=")
            if (name in sp.long and not eq) or name in sp.long_opt:
                continue
            if name in sp.long_val:
                if not eq:
                    if i >= len(args):
                        raise Deny(f"`{cmd} {name}` needs a value")
                    i += 1
                continue
            raise Deny(f"`{cmd} {name}` is not an allowed option; only listed options, spelled in full, are allowed "
                       "(see the command list in the skill)")
        if a.startswith("-") and a != "-":
            for j, ch in enumerate(a[1:], 1):
                if ch in sp.short:
                    continue
                if ch in sp.short_opt:
                    break
                if ch in sp.short_val:
                    if j == len(a) - 1:
                        if i >= len(args):
                            raise Deny(f"`{cmd} -{ch}` needs a value")
                        i += 1
                    break
                raise Deny(f"`{cmd} -{ch}` (in `{a}`) is not an allowed option; it may execute or write")
            continue
        pos.append(a)
    if sp.max_pos is not None and len(pos) > sp.max_pos:
        raise Deny(f"{cmd} takes at most {sp.max_pos} file operand here (a second operand is an output file)")
    return pos


def _broad_search_root(path: str, base: str) -> bool:
    """A recursive search of $HOME, one of its ancestors or its config folders would read credential files."""
    real = _real(os.path.join(base, _expand(path)))
    home = _real(os.path.expanduser("~"))
    if re.fullmatch(r"([a-z]:)?/", real) or (home + "/").startswith(real.rstrip("/") + "/"):
        return True
    return any(real == f"{home}/{d}" for d in (".config", ".local", ".local/share", ".cache", "Library",
                                               "Library/Application Support", "appdata", "appdata/local",
                                               "appdata/roaming"))


def check_find(args: list[str]) -> None:
    i = 0
    while i < len(args):
        a = args[i]
        i += 1
        if a in ("(", ")", "!", ",") or not a.startswith("-") or a in FIND_BOOL or re.fullmatch(r"-O\d", a):
            continue
        if a in FIND_VAL or re.fullmatch(r"-newer[aBcmt][aBcmt]", a):
            if i >= len(args):
                raise Deny(f"`find {a}` needs a value")
            i += 1
            continue
        raise Deny(f"`find {a}` is not allowed (only tests and -print/-printf/-ls; nothing that executes, deletes "
                   "or writes)")


def check_git(args: list[str], base: str) -> None:
    i, cwd = 0, base
    while i < len(args) and args[i].startswith("-"):
        a = args[i]
        if a == "--version" and len(args) == 1:
            return
        if a == "-C" and i + 1 < len(args):
            cwd = os.path.normpath(os.path.join(cwd, _expand(args[i + 1])))
            i += 2
            continue
        if a == "-c" and i + 1 < len(args):
            if args[i + 1] not in GIT_C_OK:
                raise Deny("`git -c` can configure command execution; only core.hooksPath=/dev/null, "
                           "advice.detachedHead=false and color.ui=never are allowed")
            i += 2
            continue
        if a in ("--no-pager", "--no-optional-locks", "--literal-pathspecs"):
            i += 1
            continue
        raise Deny(f"git option {a} is not allowed")
    if i >= len(args):
        raise Deny("git needs a subcommand")
    sub, rest = args[i], args[i + 1:]
    tmp_ctx = under_tmp(cwd)
    if tmp_ctx and sub != "clone" and os.path.isdir(cwd) and not os.path.isdir(os.path.join(cwd, ".git")):
        raise Deny(f"git in {cwd} needs `-C` to point at the root of a checkout you cloned (a folder with .git); "
                   "a candidate's subfolder could hold a planted repository with hostile config")
    if sub == "clone":
        return _check_clone(rest, cwd)
    for a in rest:
        if a == "--":
            break
        if a.startswith("--"):
            name = a.split("=", 1)[0]
            if name not in GIT_SAFE_EXACT and any(d == name or (len(name) >= 3 and d.startswith(name))
                                                  for d in GIT_DANGER_LONG):
                raise Deny(f"`git {sub} {a}` can execute or write (git also accepts abbreviations of such options)")
        elif a.startswith("-") and sub == "grep":
            for ch in a[1:]:
                if ch == "O":
                    raise Deny(f"`git grep {a}` opens files in a pager command; not allowed")
                if ch in "efABCm":
                    break
    if sub == "remote" and (not rest or rest[0] in ("-v", "get-url", "show")):
        return
    if sub == "tag" and (not rest or rest[0] in ("-l", "--list")):
        return
    if sub == "branch" and all(a in ("-a", "-r", "-v", "-vv", "--list") for a in rest):
        return
    if sub in GIT_READ:
        return
    if sub in GIT_TMP_WRITE:
        if not tmp_ctx:
            raise Deny(f"git {sub} is allowed only with `git -C /tmp/<checkout>`")
        if sub == "worktree":
            pos = [a for a in rest[1:] if not a.startswith("-")]
            if rest[:1] == ["list"] or (rest[:1] == ["add"] and pos and under_tmp(os.path.join(cwd, _expand(pos[0])))):
                return
            raise Deny("git worktree is allowed only as `list` or `add /tmp/<path> <commit>`")
        return
    raise Deny(f"git {sub} is not a read-only subcommand")


def _check_clone(rest: list[str], cwd: str) -> None:
    pos = parse_opts("git clone", rest, GIT_CLONE)
    if len(pos) != 2 or not under_tmp(os.path.join(cwd, _expand(pos[1]))):
        raise Deny("git clone is allowed only as `git clone [--depth N] https://... /tmp/<dest>` (pin a commit after)")
    if not pos[0].startswith("https://"):
        raise Deny("git clone is allowed only from an https:// URL")


def check_gh(args: list[str]) -> None:
    for a in args:
        if a == "--":
            break
        if a.startswith("--") and a.split("=", 1)[0] in GH_DENY_LONG:
            raise Deny(f"`gh ... {a}` can write or open a browser; gh is allowed read-only (GET) only")
        if a.startswith("-") and not a.startswith("--") and GH_DENY_SHORT & set(a[1:]):
            raise Deny(f"`gh ... {a}` can write or open a browser (-f/-F/-X/-w); gh is allowed read-only (GET) only")
    if not any(tuple(args[: len(k)]) == k for k in GH_READ):
        raise Deny("gh is allowed only for: api (GET), search, repo view, release/issue/pr list|view")


def check_python(args: list[str]) -> None:
    rest = [a for a in args if a != "-I"]
    if not rest or _real(_expand(rest[0])) != _norm(AUDIT_CLI):
        raise Deny("python is allowed only to run the reuse_intel.py audit CLI shipped with this skill")
    for a in rest[1:]:
        if a == "--dir" or a.startswith("--dir="):
            raise Deny("save decision records to the default folder; --dir is not allowed during research")
        if a == "--policy" or a.startswith("--policy="):
            raise Deny("the project's own policy applies; --policy is not allowed during research (a candidate's "
                       "file could loosen the gates)")
    sub = next((a for a in rest[1:] if not a.startswith("-")), None)
    if sub not in CLI_RESEARCH:
        raise Deny(f"audit CLI subcommand {sub!r} is not available to the researcher (allowed: "
                   f"{', '.join(sorted(CLI_RESEARCH))}); approvals and verification are recorded by the main session")


def check_segment(seg: list[Tok], heredoc: bool, base: str) -> None:
    words, shadows = [t.text for t in seg], [t.shadow for t in seg]
    for w, sh in zip(words, shadows):
        check_secret(w, base, sh)
        if BRACE.search(sh):
            raise Deny(f"brace expansion in {w!r} is not allowed; write each argument out")
    while words and ASSIGN.match(words[0]):
        if not words[0].startswith("REUSE_INTEL_"):
            raise Deny(f"environment assignment {words[0].split('=')[0]} is not allowed (only REUSE_INTEL_*)")
        words, shadows = words[1:], shadows[1:]
    if not words:
        if heredoc:
            raise Deny("heredoc input is only allowed for the audit CLI")
        return
    cmd, args = words[0], words[1:]
    if "/" in cmd:
        if os.path.basename(cmd) in ("python3", "python") and cmd.startswith("/usr/bin/"):
            cmd = os.path.basename(cmd)
        else:
            raise Deny(f"run commands by name, not path ({cmd}); candidate checkouts may ship look-alike binaries")
    if heredoc and cmd not in ("python3", "python"):
        raise Deny("heredoc input is only allowed for the audit CLI")
    if cmd not in FREE:
        for a, sh in zip(args, shadows[1:]):
            if sh[:1] in ("*", "?", "["):
                raise Deny(f"unquoted glob {a!r} could expand to a file named like an option; write ./{a} or quote it")
    if cmd in FREE:
        if cmd == "jq" and any(re.search(r"\$ENV\b|(^|[^\w$.])env\b", a) for a in args):
            raise Deny("jq `env`/`$ENV` reads the environment (tokens); not allowed during research")
        if cmd in ("grep", "egrep", "fgrep") and any(re.fullmatch(r"-[A-Za-z]*[rR][A-Za-z]*|--recursive|"
                                                                  r"--dereference-recursive", a) for a in args):
            for a in args:
                if not a.startswith("-") and _broad_search_root(a, base):
                    raise Deny(f"recursive grep over {a} would read credential files; search a project folder")
        return
    if cmd in SPECS:
        pos = parse_opts(cmd, args, SPECS[cmd])
        if cmd == "rg":
            for a in pos[1:] if not any(x in args for x in ("--files", "--type-list")) else pos:
                if _broad_search_root(a, base):
                    raise Deny(f"rg over {a} would read credential files; search a project folder")
        return
    if cmd == "find":
        return check_find(args)
    if cmd == "sed":
        if len(args) < 2 or args[0] != "-n" or not re.fullmatch(r"[0-9,$p; ]+", args[1]) or \
                any(a.startswith("-") for a in args[2:]):
            raise Deny("sed is allowed only as `sed -n 'A,Bp' FILE...` (line ranges, no other options)")
        return
    if cmd == "tar":
        if not args or not re.fullmatch(r"-?[tvzjJf]+", args[0]) or args[0].count("t") != 1:
            raise Deny("tar is allowed only for listing (`tar -tf ARCHIVE` / `tar -tzf ARCHIVE`)")
        rest = args[1:]
        if "f" in args[0]:
            if not rest or (rest[0].startswith("-") and rest[0] != "-") or ":" in rest[0]:
                raise Deny("tar -f needs a local archive path (no options, no host:path)")
            rest = rest[1:]
        if any(a.startswith("-") for a in rest):
            raise Deny("tar listing takes no further options (some run programs, e.g. --checkpoint-action, "
                       "--use-compress-program, --to-command)")
        return
    if cmd == "unzip":
        if not args or args[0] not in ("-l", "-v", "-Z", "-Z1", "-p") or any(a.startswith("-") for a in args[1:]):
            raise Deny("unzip is allowed only as `unzip -l|-v|-Z|-p ARCHIVE [MEMBER...]` (list, or print to stdout)")
        return
    if cmd == "git":
        return check_git(args, base)
    if cmd == "gh":
        return check_gh(args)
    if cmd == "npm":
        if not args or args[0] not in NPM_READ:
            raise Deny("npm is allowed only for registry/metadata reads (view, info, search, ls, outdated, explain)")
        parse_opts("npm", args[1:], NPM_SPEC)
        return
    if cmd in ("pip", "pip3"):
        if not args or args[0] not in PIP_READ:
            raise Deny("pip is allowed only for show/list/index/inspect")
        parse_opts(cmd, args[1:], PIP_SPEC)
        return
    if cmd in ("python3", "python"):
        return check_python(args)
    if cmd == "command" and args[:1] == ["-v"]:
        return
    if cmd in LOOPS:
        raise Deny(LOOP_HINT)
    raise Deny(f"`{cmd}` is not on the research allowlist (read-only commands and the audit CLI only); "
               "no installs, builds, tests or candidate code during research")


def check(command: str, cwd: str | None = None) -> None:
    if not command.strip():
        return
    base = cwd or os.getcwd()
    local, rest = leading_vars(command.strip(), base)
    try:
        toks, _ = lex(rest, local)  # the heredoc body is data for the audit CLI
    except Deny:
        if FOR_LOOP.search(rest):
            raise Deny(LOOP_HINT) from None
        raise
    segments: list[tuple[list[Tok], bool]] = []
    seg: list[Tok] = []
    heredoc = False
    i = 0
    while i < len(toks):
        t = toks[i]
        nxt = toks[i + 1] if i + 1 < len(toks) else None
        if not t.op:
            seg.append(t)
        elif t.text in SEPARATORS:
            segments.append((seg, heredoc))
            seg, heredoc = [], False
        elif t.text == "&":
            raise Deny("background jobs are not allowed")
        elif t.text in ("<<", "<<-"):
            heredoc = True
        elif t.text in OUT_REDIRECTS:
            if nxt is None or nxt.op:
                raise Deny("process substitution and bare redirections are not allowed")
            if seg and seg[-1].text.isdigit():
                seg.pop()
            if nxt.text != "/dev/null" and not (t.text == ">&" and nxt.text.isdigit()):
                raise Deny("output redirection is not allowed (except to /dev/null); research never writes files")
            i += 2
            continue
        elif t.text in ("<", "<<<"):
            if nxt is None or nxt.op:
                raise Deny("process substitution and bare redirections are not allowed")
            if t.text == "<":
                check_secret(nxt.text, base, nxt.shadow)
            i += 2
            continue
        else:
            raise Deny(f"shell operator {t.text!r} is not allowed")
        i += 1
    segments.append((seg, heredoc))
    for words, hd in segments:
        check_segment(words, hd, base)
        if words and words[0].text == "cd" and len(words) > 1 and words[1].text != "-":
            base = os.path.normpath(os.path.join(base, _expand(words[1].text)))


def _is_agent(agent_type, name: str) -> bool:
    """A plugin agent is reported as `plugin:name`, a project or user agent as `name`."""
    return isinstance(agent_type, str) and (agent_type == name or agent_type.endswith(":" + name))


def main(argv=None) -> int:
    """PreToolUse entry point. With --only-agent NAME (for a plugin or settings hook, which fires in every agent), only
    tool calls made inside the subagent named NAME are checked; everything else passes through."""
    argv = sys.argv[1:] if argv is None else argv
    only_agent = argv[1] if len(argv) >= 2 and argv[0] == "--only-agent" else None
    try:
        event = json.loads(sys.stdin.buffer.read())
    except ValueError:
        event = {}
    if not isinstance(event, dict):
        event = {}
    if only_agent and event and not _is_agent(event.get("agent_type"), only_agent):
        return 0
    tool = event.get("tool_name")
    tin = event.get("tool_input") or {}
    cwd = event.get("cwd") if isinstance(event.get("cwd"), str) else None
    try:
        if tool in ("Read", "Grep", "Glob"):
            for key in ("file_path", "path", "pattern", "glob"):
                if isinstance(tin.get(key), str):
                    check_secret(tin[key], (cwd or os.getcwd()) if key in ("file_path", "path") else None)
            return 0
        if tool not in (None, "Bash"):
            return 0
        command = tin.get("command")
        if not isinstance(command, str):
            raise Deny("missing command")
        check(command, cwd)
    except Deny as exc:
        print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                                 "permissionDecisionReason": f"reuse-research read-only guard: {exc}"}}))
        return 0
    except Exception as exc:  # a bug in the guard must block the call, not wave it through
        print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                                 "permissionDecisionReason": "reuse-research read-only guard failed "
                                                 f"({type(exc).__name__}), so the call was blocked; try a simpler "
                                                 "command"}}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
