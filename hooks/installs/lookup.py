"""Looks one package up: does it exist, is it reported malicious or exploited, does it imitate a popular name.

The public registry is asked first. Only a name that exists there is sent to osv.dev and to the download counters.
"""

from __future__ import annotations

import json
import re
import string
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import quote

from lib.http import ProviderError
from lib.model import ProviderStatus
from providers import cisa_kev, osv

NAMES = Path(__file__).resolve().parent / "names"
OSV_NAMES = {"npm": "npm", "pypi": "PyPI", "cargo": "crates.io"}
SITES = {"npm": "npm", "pypi": "PyPI", "cargo": "crates.io"}
TTL_HOURS = 1.0
FEW = {"npm": 10_000, "pypi": 40_000}   # downloads per week on npm, per month on PyPI


class Finding:
    def __init__(self, kind: str, text: str):
        self.kind = kind    # missing, malicious, placeholder, exploited or lookalike
        self.text = text


# -- versions ---------------------------------------------------------------
def _numbers(text: str):
    m = re.fullmatch(r"v?(\d+(?:\.\d+)*)(?:\.post\d+|\+[\w.]+)?", text.strip())
    return tuple(int(n) for n in m.group(1).split(".")) if m and len(m.group(1)) < 80 else None


def _pad(version: tuple) -> tuple:
    return version + (0,) * (6 - len(version))


def _bump(version: tuple, index: int) -> tuple:
    return version[:index] + (version[index] + 1,)


def _clause(ecosystem: str, op: str, text: str):
    """[(comparison, version)] for one constraint, or None when this small reader does not understand it."""
    wild = re.sub(r"(\.[*xX])+$", "", text)
    v = _numbers(wild)
    if v is None:
        return None
    if wild != text:
        return [(">=", v), ("<", _bump(v, len(v) - 1))] if op in ("", "=", "==", "^", "~") else None
    if op in (">=", "<=", ">", "<", "!="):
        return [(op, v)]
    if op == "~=":
        return [(">=", v), ("<", _bump(v, len(v) - 2))] if len(v) > 1 else None
    if op == "~":
        return [(">=", v), ("<", _bump(v, min(1, len(v) - 1)))]
    if op == "^" or op == "" and ecosystem == "cargo":
        index = next((i for i, n in enumerate(v) if n), len(v) - 1)
        return [(">=", v), ("<", _bump(v, index))]
    if ecosystem == "npm" and len(v) < 3:   # "18" means 18.x
        return [(">=", v), ("<", _bump(v, len(v) - 1))]
    return [("==", v)]


def constraints(ecosystem: str, spec: str):
    """The spec as comparisons, [] for "newest", None when it is not understood."""
    spec = spec.strip()
    if spec.startswith("@"):
        spec = spec[1:]
    if spec in ("", "*", "latest", "x"):
        return []
    out: list = []
    for part in re.split(r"\s*,\s*" if ecosystem != "npm" else r"\s+(?![\d])", spec):
        m = re.fullmatch(r"(\^|~=|~|===?|>=|<=|!=|=|>|<)?\s*([^\s=<>~^!]+)", part)
        clause = _clause(ecosystem, m.group(1) or "", m.group(2)) if m else None
        if clause is None:
            return None
        out += clause
    return out


def newest(versions, wanted: list):
    """The highest released version that fits, or None."""
    tests = {">=": lambda a, b: a >= b, "<=": lambda a, b: a <= b, ">": lambda a, b: a > b,
             "<": lambda a, b: a < b, "!=": lambda a, b: a != b, "==": lambda a, b: a == b}
    fit = [(n, v) for v in versions for n in [_numbers(v)] if n and len(n) <= 6 and
           all(tests[op](_pad(n), _pad(w[:6])) for op, w in wanted)]
    return max(fit, key=lambda x: _pad(x[0]))[1] if fit else None


# -- registries -------------------------------------------------------------
def _get(http, name: str, url: str, headers=None, parse_json=True):
    return http.get(ProviderStatus(name), "get", url, TTL_HOURS, headers or {}, parse_json)


def _npm(http, name: str, spec: str):
    base = "https://registry.npmjs.org/" + quote(name, safe="@")
    wanted = constraints("npm", spec)
    text = spec.lstrip("@=v ")
    if wanted == []:
        path = "latest"
    elif re.fullmatch(r"\d+\.\d+\.\d+[\w.+-]*", text) or re.fullmatch(r"[a-z][\w.-]*", text, re.I) and wanted is None:
        path = quote(text, safe="")
    else:
        path = ""
    if path:
        r = _get(http, "install-npm", f"{base}/{path}")
        if r.found and isinstance(r.data, dict):
            return True, r.data.get("version"), r.data
        if path != "latest":
            r = _get(http, "install-npm", f"{base}/latest")
        return r.found, None, r.data if r.found else {}
    r = _get(http, "install-npm-all", base, {"Accept": "application/vnd.npm.install-v1+json"})
    versions = (r.data or {}).get("versions") or {}
    version = newest(versions, wanted) if wanted else None
    return r.found, version, versions.get(version) or {}


def _pypi(http, name: str, spec: str):
    r = _get(http, "install-pypi", f"https://pypi.org/pypi/{quote(name, safe='')}/json")
    if not r.found:
        return False, None, {}
    data = r.data or {}
    releases = data.get("releases") or {}
    wanted = constraints("pypi", spec)
    exact = re.fullmatch(r"(?:@|===?)\s*([\w.!+-]+)", spec.strip())
    if wanted == []:
        version = (data.get("info") or {}).get("version")
    elif exact and exact.group(1) in releases:
        version = exact.group(1)
    else:
        version = newest([v for v, files in releases.items() if files], wanted) if wanted else None
    return True, version, {}


def _cargo(http, name: str, spec: str):
    low = name.lower()
    folder = {1: "1", 2: "2", 3: f"3/{low[0]}"}.get(len(low), f"{low[:2]}/{low[2:4]}")
    r = _get(http, "install-cargo", f"https://index.crates.io/{folder}/{low}", parse_json=False)
    if not r.found:
        return False, None, {}
    versions = []
    for line in (r.data or b"").splitlines():
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if isinstance(row, dict) and not row.get("yanked") and isinstance(row.get("vers"), str):
            versions.append(row["vers"])
    wanted = constraints("cargo", spec)
    return True, None if wanted is None else newest(versions, wanted), {}


# -- look-alikes ------------------------------------------------------------
_popular: dict = {}


def popular(ecosystem: str) -> dict:
    """name -> itself, plus the name without separators -> name. Empty for registries without a list."""
    if ecosystem not in _popular:
        try:
            names = (NAMES / f"{ecosystem}.txt").read_text(encoding="utf-8").splitlines()
        except OSError:
            names = []
        names = [n for n in names if n and not n.startswith("#")]
        squashed: dict = {}
        for n in names:
            squashed.setdefault(squash(n), n)
        _popular[ecosystem] = {"names": {n.lower() for n in names}, "squashed": squashed}
    return _popular[ecosystem]


def squash(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


def lookalike(ecosystem: str, name: str):
    """The popular name this one could be mistaken for: one letter added, dropped, changed or two swapped, or the
    same letters with other separators. None for popular names themselves and for very short ones."""
    known = popular(ecosystem)
    if name.lower() in known["names"]:
        return None
    s = squash(name)
    if len(s) < 4:
        return None
    index = known["squashed"]
    if s in index:
        return index[s]
    if len(s) < 5:
        return None
    letters = string.ascii_lowercase + string.digits
    near = {s[:i] + s[i + 1:] for i in range(len(s))}
    near |= {s[:i] + s[i + 1] + s[i] + s[i + 2:] for i in range(len(s) - 1)}
    near |= {s[:i] + c + s[i + 1:] for i in range(len(s)) for c in letters}
    near |= {s[:i] + c + s[i:] for i in range(len(s) + 1) for c in letters}
    hits = sorted(index[n] for n in near if len(n) >= 5 and n in index)
    return hits[0] if hits else None


def downloads(http, ecosystem: str, name: str):
    """Recent downloads, or None when unknown."""
    if ecosystem == "npm":
        r = _get(http, "install-downloads", "https://api.npmjs.org/downloads/point/last-week/" + quote(name, safe="@/"))
    else:
        r = _get(http, "install-downloads", "https://packages.ecosyste.ms/api/v1/registries/pypi.org/packages/" +
                 quote(name, safe=""))
    count = (r.data or {}).get("downloads") if r.found and isinstance(r.data, dict) else None
    return count if isinstance(count, int) else None


# -- one package ------------------------------------------------------------
def check(http, package, logged_in: bool = False) -> tuple:
    """(finding or None, [notes about what could not be checked])."""
    eco, name = package.ecosystem, package.name
    site = SITES[eco]
    try:
        exists, version, meta = {"npm": _npm, "pypi": _pypi, "cargo": _cargo}[eco](http, name, package.spec)
    except ProviderError:
        return None, [f"{name}: {site} did not answer"]
    near = lookalike(eco, name)
    if not exists:
        if logged_in and name.startswith("@"):
            return None, [f"{name}: not public on npm; you are logged in, so it may be a private package"]
        hint = f" Did you mean {near}?" if near else ""
        private = " It could also be a private package." if name.startswith("@") else ""
        return Finding("missing", f"{name} does not exist on {site}.{hint}{private}"), []
    notes: list = []
    repository = json.dumps(meta.get("repository") or "") if eco == "npm" else ""
    if "npm/security-holder" in repository:
        return Finding("placeholder", f"{name} is only a placeholder that npm put there. npm does this for packages "
                                      f"it removed as malicious and for reserved names."), []
    if version is None:
        notes.append(f"{name}: known vulnerabilities not checked, because the version to be installed is not clear")
    else:
        try:
            finding = _vulnerabilities(http, eco, name, version, notes)
        except ProviderError:
            finding = None
            notes.append(f"{name}: osv.dev did not answer, so malware and vulnerability reports were not checked")
        if finding:
            return finding, notes
    if near:
        try:
            count = downloads(http, eco, name)
        except ProviderError:
            count = None
        if count is None:
            notes.append(f"{name}: its name is close to the popular {near}; its download count is not available")
        elif count < FEW[eco]:
            period = "last week" if eco == "npm" else "last month"
            return Finding("lookalike", f"{name} looks like the popular package {near}, but had only {count:,} "
                                        f"downloads {period}. Is this the one you want?"), notes
    return None, notes


def _vulnerabilities(http, eco: str, name: str, version: str, notes: list):
    query = {"package": {"name": name, "ecosystem": OSV_NAMES[eco]}, "version": version}
    r = http.post_json(ProviderStatus("install-osv"), "query", f"{osv.API}/query", query, TTL_HOURS)
    vulns = [v for v in (r.data or {}).get("vulns") or [] if isinstance(v, dict) and not v.get("withdrawn")]
    ids = {v.get("id"): [i for i in [v.get("id")] + (v.get("aliases") or []) if isinstance(i, str)] for v in vulns}
    reports = sorted(i for all_ids in ids.values() for i in all_ids if i.startswith("MAL-"))
    if reports:
        return Finding("malicious", f"{name} {version} is reported as malicious ({reports[0]}, "
                                    f"https://osv.dev/vulnerability/{reports[0]}).")
    cves = {i for all_ids in ids.values() for i in all_ids if i.startswith("CVE-")}
    if not cves:
        return None
    try:
        kev = http.get(ProviderStatus(cisa_kev.NAME), "catalog", cisa_kev.URL, 24.0)
        exploited = {v.get("cveID") for v in (kev.data or {}).get("vulnerabilities") or []}
    except ProviderError:
        notes.append(f"{name}: the CISA list of exploited vulnerabilities did not answer")
        return None
    hits = sorted(cves & exploited)
    if not hits:
        return None
    current = _numbers(version) or ()
    fixes = set()
    for v in vulns:
        if set(ids[v.get("id")]) & set(hits):
            fixes |= set(osv.fixed_versions(v, SimpleNamespace(osv_ecosystem=OSV_NAMES[eco])))
    later = sorted((n, f) for f in fixes for n in [_numbers(f)] if n and _pad(n[:6]) > _pad(current[:6]))
    advice = f" {later[0][1]} or newer has a fix." if later else ""
    return Finding("exploited", f"{name} {version} has {hits[0]}, which attackers are known to use "
                                f"(CISA list of exploited vulnerabilities).{advice}")
