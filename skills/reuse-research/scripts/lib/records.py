"""Read saved decision records (list, brief, session line, Markdown report) and pre-fill new ones from audits.

Everything here is pure apart from reading the record folder; nothing touches the network. Record and audit text is
untrusted: it is flattened before it is printed and escaped before it goes into Markdown.
"""

from __future__ import annotations

import datetime as _dt
import json
import os
import re
import unicodedata
from urllib.parse import quote

from .decision import EXTERNAL, GATES
from .model import SCHEMA_VERSION

UTC = _dt.timezone.utc  # noqa: UP017 - datetime.UTC needs Python 3.11; this module runs on 3.9

MAX_RECORD_BYTES = 1_000_000
MAX_SHOWN = 20
MAX_OBJECTIVE = 160
MAX_TITLE = 100
SUPERSEDED = re.compile(r"\.\d{8}(T\d+Z?)?\.json$")


# --- shared helpers -----------------------------------------------------------


def _dict(v) -> dict:
    return v if isinstance(v, dict) else {}


def _list(v) -> list:
    if isinstance(v, list):
        return v
    return [] if v is None or v == "" or v == {} else [v]


def _text(v, depth: int = 0) -> str:
    """Any JSON value as one plain line: no newlines, control, bidi or surrogate characters."""
    if v is None or depth > 3:
        return ""
    try:
        if isinstance(v, dict):
            raw = "; ".join(f"{k}: {t}" for k, t in ((k, _text(x, depth + 1)) for k, x in v.items()) if t)
        elif isinstance(v, list):
            raw = "; ".join(t for t in (_text(x, depth + 1) for x in v) if t)
        else:
            raw = str(v)
    except ValueError:  # an integer too large to print
        return ""
    raw = "".join(" " if unicodedata.category(c).startswith("C") else c for c in raw)
    return " ".join(raw.split())


def _cut(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[:limit - 1].rstrip() + "…"


def _when(v) -> _dt.datetime | None:
    if not isinstance(v, str):
        return None
    try:
        d = _dt.datetime.fromisoformat(v.strip().replace("Z", "+00:00"))
        d = d if d.tzinfo else d.replace(tzinfo=UTC)
        return d.astimezone(UTC)
    except (ValueError, OverflowError):
        return None


# --- listing ------------------------------------------------------------------


def _load(base: str) -> tuple[list[tuple[str, dict, bool]], int, list[str]]:
    """(path, record, is_draft) for every current record, the superseded count and the unreadable file names."""
    records: list[tuple[str, dict, bool]] = []
    bad: list[str] = []
    superseded = 0
    try:
        names = sorted(os.listdir(base))
    except (OSError, ValueError):
        return records, superseded, bad
    for name in names:
        if not name.endswith(".json") or name.startswith("."):
            continue
        if SUPERSEDED.search(name):
            superseded += 1
            continue
        path = os.path.join(base, name)
        try:
            if not os.path.isfile(path) or os.path.getsize(path) > MAX_RECORD_BYTES:
                raise ValueError("not a small regular file")
            with open(path, encoding="utf-8") as fh:
                rec = json.load(fh)
            if not isinstance(rec, dict):
                raise ValueError("not a JSON object")
        except (OSError, ValueError, RecursionError):
            bad.append(name)
            continue
        records.append((path, rec, name.endswith(".draft.json")))
    return records, superseded, bad


def _candidate(rec: dict) -> str | None:
    sc = _dict(rec.get("selected_candidate"))
    pkg = _dict(sc.get("package"))
    if pkg.get("name") and pkg.get("version"):
        eco = _text(pkg.get("ecosystem"))
        return f"{eco + ':' if eco else ''}{_text(pkg['name'])}@{_text(pkg['version'])}"
    sha = _text(sc.get("source_commit"))
    url = _text(sc.get("repository_url") or sc.get("source_repository") or sc.get("url"))
    match = re.search(r"github\.com[/:]([^/\s]+/[^/\s#?]+)", url)
    name = (match.group(1)[:-4] if match.group(1).endswith(".git") else match.group(1)) if match else ""
    name = name or _text(sc.get("name"))
    if sha and name:
        return f"{name}@{sha[:7]}"
    paths = ", ".join(t for t in (_text(p) for p in _list(sc.get("internal_paths"))) if t)
    return paths or name or None


def _recheck(rec: dict, age: int | None, now: _dt.datetime | None, recheck_days: int) -> str | None:
    for gate in _list(rec.get("gate_results")):
        exc = _dict(_dict(gate).get("exception"))
        expiry = _when(exc.get("expiry"))
        if expiry and now and expiry < now:
            return f"exception for {_text(_dict(gate).get('gate'))} expired {expiry.date().isoformat()}"
    if rec.get("decision") in EXTERNAL and age is not None and age > recheck_days:
        return f"{age} days old"
    return None


def _entry(path: str, rec: dict, draft: bool, now: _dt.datetime | None, recheck_days: int) -> dict:
    created = _when(rec.get("created_at"))
    age = (now - created).days if now and created else None
    brief = _dict(rec.get("feature_brief"))
    return {
        "feature_id": _text(rec.get("feature_id")) or os.path.basename(path).split(".")[0],
        "path": path,
        "decision": _text(rec.get("decision")) or None,
        "status": "DRAFT" if draft else (_text(rec.get("status")) or "UNKNOWN"),
        "risk_tier": _text(rec.get("risk_tier")) or None,
        "created_at": _text(rec.get("created_at")) or None,
        "age_days": age,
        "candidate": _candidate(rec),
        "objective": _cut(_text(brief.get("objective")), MAX_OBJECTIVE),
        "recheck": _recheck(rec, age, now, recheck_days),
    }


def _haystack(rec: dict) -> str:
    parts = [rec.get("feature_id"), _dict(rec.get("feature_brief")).get("objective"), _candidate(rec),
             _dict(rec.get("selected_candidate")).get("name"), rec.get("decision"), rec.get("decision_rationale")]
    parts += [_dict(r).get("name") for r in _list(rec.get("rejected_candidates"))]
    return " ".join(_text(p) for p in parts).casefold()


def list_decisions(base: str, words: list[str], now: str, recheck_days: int = 90) -> dict:
    records, superseded, bad = _load(base)
    at = _when(now)
    wanted = [w.casefold() for w in words]
    found = [(_when(r.get("created_at")), _entry(p, r, d, at, recheck_days))
             for p, r, d in records if all(w in _haystack(r) for w in wanted)]
    found.sort(key=lambda x: (x[0] is not None, x[0] or _dt.datetime.min.replace(tzinfo=UTC)), reverse=True)
    return {"command": "decisions", "directory": base, "total": len(records), "superseded": superseded,
            "matches": [e for _, e in found], "unreadable": bad}


def brief_decisions(doc: dict) -> str:
    matches = doc.get("matches") or []
    bad = [_text(n) for n in doc.get("unreadable") or []]
    if not doc.get("total"):
        lines = [f"No saved decisions in {_text(doc.get('directory'))}."]
    elif not matches:
        lines = [f"No saved decision matches those words ({doc['total']} searched)."]
    else:
        lines = []
        for m in matches[:MAX_SHOWN]:
            head = " | ".join(x for x in (m.get("feature_id"), m.get("decision"), m.get("candidate"),
                                          m.get("status")) if x)
            age = "" if m.get("age_days") is None else f" | {m['age_days']} days old"
            due = f" | recheck: {m['recheck']}" if m.get("recheck") else ""
            lines.append(f"{head}{age}{due}")
            if m.get("objective"):
                lines.append(f"    {m['objective']}")
        if len(matches) > MAX_SHOWN:
            lines.append(f"+{len(matches) - MAX_SHOWN} more")
        lines.append(f"{sum(1 for m in matches if m.get('recheck'))} due a recheck.")
    if bad:
        lines.append(f"Could not read: {', '.join(bad[:5])}{' and more' if len(bad) > 5 else ''}.")
    return "\n".join(lines)


def session_line(base: str, now: str, recheck_days: int = 90) -> str | None:
    try:
        records, _, _ = _load(base)
        at = _when(now)
        saved = [_entry(p, r, False, at, recheck_days) for p, r, draft in records if not draft]
        if not saved:
            return None
        due = sum(1 for e in saved if e["recheck"])
        noun = "decision" if len(saved) == 1 else "decisions"
        return (f"This project has {len(saved)} saved reuse {noun}, {due} due a recheck. "
                "Search them before researching the same thing again.")
    except Exception:  # noqa: BLE001 - a session-start hook must never fail on a bad record
        return None


# --- Markdown report ----------------------------------------------------------

DECISION_WORDS = {
    "REUSE_INTERNAL": "use code we already have",
    "ADOPT_EXTERNAL": "use an existing package",
    "ADAPT_EXISTING": "take existing code and change it to fit",
    "PORT_COMPONENT": "copy part of another project into ours",
    "FORK_UPSTREAM": "keep our own copy (a fork) of another project",
    "BUILD_FROM_SCRATCH": "write it ourselves",
    "NO_GO": "do not go ahead",
}
STATUS_WORDS = {
    "FINAL": "complete, nothing is waiting",
    "PENDING_APPROVAL": "waiting for approval",
    "PENDING_VERIFICATION": "waiting for a safety check at install time",
    "DRAFT": "draft, not finished",
    "BLOCKED": "blocked, a check failed",
}
GATE_WORDS = {
    "functional_compatibility": "Does what we need",
    "runtime_architecture": "Fits how our code runs",
    "licensing_policy": "Licence allows our use",
    "known_vulnerability": "No known security hole under attack",
    "high_severity_vulnerability": "No serious known security hole",
    "artifact_integrity": "The download is the genuine file",
    "malicious_behavior": "No sign of harmful code",
    "maintenance_viability": "Still looked after",
}
RESULT_WORDS = {
    "PASS": "Yes",
    "FAIL": "No",
    "UNKNOWN": "Not known",
    "NOT_APPLICABLE": "Does not apply",
    "PENDING_VERIFICATION": "To be checked at install",
}
# The meanings in references/security-policy.md.
TIER_WORDS = {
    "T0": "reference only, never copied, installed or run",
    "T1": "a normal dependency with limited privilege",
    "T2": "handles untrusted input, network or sensitive data, sign-in, or a production-critical path",
    "T3": "privileged or trust-critical code, such as cryptography, permissions, secrets or build tools",
}


def _esc(v) -> str:
    """Untrusted value as inert inline Markdown (safe in a paragraph, list item or table cell)."""
    t = _text(v).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    t = re.sub(r"([\\`|\[\]])", r"\\\1", t)
    t = t.replace("://", ":\\//") if t.lower().startswith(("javascript:", "data:", "vbscript:")) else t
    return "\\" + t if t.startswith(("#", "-", "+", "*", "=", "~", "_")) else t


def _code(v) -> str:
    t = _text(v).translate({ord("`"): "'", ord("<"): "‹", ord(">"): "›"}).replace("|", "\\|")
    return f"`{t}`" if t else ""


def _href(v) -> str | None:
    """An http(s) URL that is safe inside ``(...)``, else None."""
    if not isinstance(v, str) or not v.strip().lower().startswith(("http://", "https://")):
        return None
    try:
        return quote(v.strip(), safe=":/?#@!$&'*+,;=%-._~")
    except UnicodeError:
        return None


def _words(table: dict, v, missing: str = "not recorded") -> str:
    key = _text(v)
    return table.get(key) or (_esc(key) if key else missing)


def _bullets(value, numbered: bool = False) -> list[str]:
    items = [t for t in (_esc(x) for x in _list(value)) if t]
    return [f"{i}. {t}" if numbered else f"- {t}" for i, t in enumerate(items, 1)]


def _section(out: list[str], title: str, lines: list[str]) -> None:
    if lines:
        out.extend(["", f"## {title}", ""])
        out.extend(lines)


def _headline(rec: dict) -> str:
    decision = _text(rec.get("decision"))
    words = _words(DECISION_WORDS, decision)
    sc = _dict(rec.get("selected_candidate"))
    if decision == "ADOPT_EXTERNAL" and not _dict(sc.get("package")):
        words = "use an existing project"
    line = f"**Decision: {words}**"
    candidate = _candidate(rec)
    if candidate:
        line += f", {_code(candidate)}"
    if _text(sc.get("license")):
        line += f" (licence: {_esc(sc['license'])})"
    status = _words(STATUS_WORDS, rec.get("status"))
    return f"{line}. Status: {status}."


def _waiting(rec: dict) -> list[str]:
    lines = []
    for p in _list(rec.get("pending")):
        p = _dict(p)
        gate = _words(GATE_WORDS, p.get("gate"), "a check")
        kind = _text(p.get("kind"))
        if kind == "approval":
            lines.append("- A person has to approve this before it is used.")
        elif kind == "exception":
            lines.append(f"- A person has to accept the risk: \"{gate}\" is not known.")
        elif kind == "verification":
            lines.append(f"- At install time, check: \"{gate}\".")
        elif _text(p.get("todo")):
            lines.append(f"- {_esc(p['todo'])}")
    return lines


def _checks(rec: dict, links: dict) -> list[str]:
    rows = []
    for g in _list(rec.get("gate_results")):
        if not isinstance(g, dict):
            continue
        result = _words(RESULT_WORDS, g.get("result"))
        exc = _dict(g.get("exception"))
        if exc:
            result += f"; risk accepted by {_esc(exc.get('approver')) or 'someone'}"
            if _text(exc.get("expiry")):
                result += f" until {_esc(_text(exc['expiry'])[:10])}"
        if _text(g.get("note")):
            result += f". {_esc(g['note'])}"
        refs = []
        for ref in _list(g.get("evidence")):
            label, url = _esc(ref), links.get(_text(ref))
            refs.append(f"[{label}]({url})" if url and label else label)
        rows.append(f"| {_words(GATE_WORDS, g.get('gate'))} | {result} | {', '.join(r for r in refs if r)} |")
    return ["| Check | Result | Sources |", "|---|---|---|", *rows] if rows else []


def _rejected(rec: dict) -> list[str]:
    rows = []
    for r in _list(rec.get("rejected_candidates")):
        item = r if isinstance(r, dict) else {"name": r}
        name, reason = _esc(item.get("name")), _esc(item.get("reason"))
        if name or reason:
            rows.append(f"| {name} | {reason} |")
    return ["| Option | Why not |", "|---|---|", *rows] if rows else []


def _sources(rec: dict) -> tuple[list[str], dict]:
    lines: list[str] = []
    links: dict[str, str] = {}
    for i, e in enumerate(_list(rec.get("evidence")), 1):
        e = e if isinstance(e, dict) else {"claim": e}
        ref = _text(e.get("id")) or str(i)
        url = _href(e.get("source_url"))
        if url:
            links[ref] = url
            host = re.sub(r"^https?://([^/?#]*).*$", r"\1", url, flags=re.I)
            source = f"[{_esc(host) or 'link'}]({url})"
        else:
            source = _code(e.get("source_url")) or _esc(e.get("provider"))
        seen = _esc(_text(e.get("observed_at"))[:10])
        tail = ", ".join(x for x in (source, f"seen {seen}" if seen else "") if x)
        lines.append(f"- {_esc(ref)}: {_esc(e.get('claim')) or 'no claim recorded'}{f' ({tail})' if tail else ''}")
    return lines, links


def report_markdown(rec: dict) -> str:
    rec = _dict(rec)
    objective = _text(_dict(rec.get("feature_brief")).get("objective"))
    title = objective or _text(rec.get("feature_id")) or "Reuse decision"
    out = [f"# {_esc(_cut(title, MAX_TITLE))}", "", _headline(rec)]
    if len(title) > MAX_TITLE:
        out += ["", f"Goal: {_esc(objective or title)}"]
    sources, links = _sources(rec)

    why = [_esc(x) for x in _list(rec.get("decision_rationale"))]
    _section(out, "Why", ["\n\n".join(w for w in why if w)] if any(why) else [])
    _section(out, "Checks", _checks(rec, links))
    _section(out, "What was rejected and why", _rejected(rec))
    _section(out, "Risks", _bullets(rec.get("risks")))
    _section(out, "Not known", _bullets(rec.get("unknowns")))
    steps = _waiting(rec)
    steps += _bullets(rec.get("blocking_conditions"))
    plan, verify = _bullets(rec.get("implementation_plan"), True), _bullets(rec.get("verification_plan"))
    if plan:
        steps += ([""] if steps else []) + ["To build it:", "", *plan]
    if verify:
        steps += ([""] if steps else []) + ["To check it works:", "", *verify]
    _section(out, "Next steps", steps)
    _section(out, "Sources", sources)

    tier = _text(rec.get("risk_tier"))
    footer = []
    if _text(rec.get("feature_id")):
        footer.append(f"Record {_code(rec['feature_id'])}")
    if tier:
        footer.append(f"exposure level {_esc(tier)}" + (f": {TIER_WORDS[tier]}" if tier in TIER_WORDS else ""))
    if _text(rec.get("created_at")):
        footer.append(_esc(_text(rec["created_at"])[:10]))
    if footer:
        out += ["", "---", "", " · ".join(footer)]
    return "\n".join(out) + "\n"


# --- prefill ------------------------------------------------------------------

SPDX = re.compile(r"^\(?[A-Za-z0-9.+-]+( (OR|AND|WITH) \(?[A-Za-z0-9.+-]+\)?)*\)?$")
NOT_SPDX = ("non-standard", "unknown", "noassertion", "unlicensed", "see")
MAX_IDS = 6
MAX_ADVISORY_CLAIMS = 4


def _todo(what: str) -> str:
    return f"TODO: {what}"


def _value(doc: dict, name: str):
    return _dict(_dict(doc.get("facts")).get(name)).get("value")


def _codes(doc: dict) -> set[str]:
    return {_text(_dict(f).get("code")) for f in _list(doc.get("findings"))}


class _Evidence:
    def __init__(self, now: str):
        self.items: list[dict] = []
        self.now = now

    def add(self, claim: str, fact_: dict, provider: str, url: str | None = None) -> str:
        ref = f"E{len(self.items) + 1}"
        self.items.append({"id": ref, "claim": _cut(_text(claim), 200), "provider": fact_.get("provider")
                           if fact_.get("provider") not in (None, "derived") else provider,
                           "source_url": url or fact_.get("source_url"),
                           "observed_at": fact_.get("observed_at") or self.now, "confidence": "high"})
        return ref


def _spdx(values: list) -> str | None:
    """The one identified licence when every source that names one agrees, else None."""
    seen: dict[frozenset, str] = {}
    for raw in values:
        text = raw.strip() if isinstance(raw, str) else ""
        if not text or text.lower() in NOT_SPDX:
            continue
        if len(text) > 80 or not SPDX.match(text):
            return None
        key = frozenset(t.upper() for t in re.findall(r"[A-Za-z0-9.+-]+", text) if t not in ("OR", "AND", "WITH"))
        seen.setdefault(key, text)
    return next(iter(seen.values())) if len(seen) == 1 else None


def _licence(pkg: dict, repo: dict, ev: _Evidence) -> tuple[str | None, list[str]]:
    values, refs = [], []
    fact_ = _dict(_dict(pkg.get("facts")).get("license"))
    if fact_:
        meta = _dict(fact_.get("value"))
        deps = [x for x in _list(meta.get("depsdev")) if isinstance(x, str) and x.lower() not in NOT_SPDX]
        if deps:
            values.append(deps[0] if len(deps) == 1 else " AND ".join(deps))
        values.append(meta.get("registry"))
        source = _dict(_dict(pkg.get("facts")).get("registry_version")) or _dict(
            _dict(pkg.get("facts")).get("depsdev_version"))
        refs.append(ev.add(f"Licence metadata: deps.dev {_text(deps) or 'none'}; registry "
                           f"{_cut(_text(meta.get('registry')), 60) or 'none'}", fact_, "registry",
                           source.get("source_url")))
    spdx_fact = _dict(_dict(_dict(repo.get("facts")).get("repository")).get("license_spdx"))
    if spdx_fact:
        values.append(spdx_fact.get("value"))
        refs.append(ev.add(f"GitHub licence detection: {_text(spdx_fact.get('value')) or 'none'}", spdx_fact,
                           "github-rest"))
    return _spdx(values), refs


def _vulnerabilities(pkg: dict, ev: _Evidence) -> dict:
    """What the advisory data proves: gate results, the evidence ids and the advisory ids."""
    fact_ = _dict(_dict(pkg.get("facts")).get("vulnerabilities"))
    value = fact_.get("value")
    codes = _codes(pkg)
    ok = isinstance(value, dict) and _dict(_dict(pkg.get("providers")).get("osv")).get("status") == "ok" \
        and "VULNERABILITY_DATA_UNAVAILABLE" not in codes
    out = {"known": "UNKNOWN", "high": "UNKNOWN", "refs": [], "note_known": "advisory data is not complete",
           "note_high": "advisory data is not complete"}
    if not pkg:
        out["note_known"] = out["note_high"] = "no package audit, so no advisory query was run"
        return out
    if not isinstance(value, dict):
        out["refs"].append(ev.add("OSV gave no vulnerability data: state unknown", fact_, "osv"))
        return out
    items = [_dict(i) for i in _list(value.get("items"))]
    head = f"OSV: {len(items)} advisories for {_text(value.get('queried_packages'))} queried package(s)"
    out["refs"].append(ev.add(head if ok else head + " (query incomplete)", fact_, "osv"))
    for item in items[:MAX_ADVISORY_CLAIMS]:
        ids = ", ".join(_text(i) for i in _list(item.get("ids"))[:3])
        fixed = ", ".join(_text(v) for v in _list(item.get("fixed_versions"))[:3]) or "none listed"
        out["refs"].append(ev.add(
            f"{ids} ({_text(item.get('severity'))}) affects {_text(item.get('package'))}; fixed: {fixed}", fact_,
            "osv", next(iter(_list(item.get("source_urls"))), None)))
    rest = [_text(_list(i.get("ids"))[0]) for i in items[MAX_ADVISORY_CLAIMS:] if _list(i.get("ids"))]
    if rest:
        more = f" and {len(rest) - MAX_IDS} more" if len(rest) > MAX_IDS else ""
        out["refs"].append(ev.add(f"Further advisories: {', '.join(rest[:MAX_IDS])}{more}", fact_, "osv"))

    kev_status = value.get("kev_status")
    exploited = [i for i in items if i.get("known_exploited") is True]
    kev_text = {"checked": f"{len(exploited)} of the advisories are in CISA KEV (exploited now)",
                "not_needed": "no CVE ids to look up in CISA KEV"}.get(kev_status, "CISA KEV status unknown")
    out["refs"].append(ev.add(kev_text, _dict(_dict(pkg.get("facts")).get("kev_catalog")), "cisa-kev"))

    deps = _value(pkg, "dependencies")
    graph = isinstance(deps, dict) and not deps.get("resolution_error")
    has_deps = graph and (deps.get("direct_count") or 0) + (deps.get("indirect_count") or 0) > 0
    complete = ok and graph and not (has_deps and not value.get("transitive_included")) \
        and kev_status in ("checked", "not_needed") and "EXPLOITATION_STATUS_UNKNOWN" not in codes
    root = _text(_dict(pkg.get("subject")).get("id"))
    if any(_text(_dict(f).get("code")) == "KNOWN_EXPLOITED_VULNERABILITY" and _text(_dict(f).get("subject")) == root
           for f in _list(pkg.get("findings"))):
        out["known"], out["note_known"] = "FAIL", "CISA KEV lists an advisory on this package"
    elif complete and "KNOWN_EXPLOITED_VULNERABILITY" not in codes:
        out["known"], out["note_known"] = "PASS", "no advisory for this version or its dependencies is in CISA KEV"
    elif "KNOWN_EXPLOITED_VULNERABILITY" in codes:
        out["note_known"] = "a dependency has an advisory in CISA KEV"

    # A severity we could not read may be high, so it counts as one to judge.
    serious = [i for i in items if i.get("severity") not in ("medium", "low", "info")]
    if serious:
        ids = [_text(_list(i.get("ids"))[0]) for i in serious if _list(i.get("ids"))]
        more = f" and {len(ids) - MAX_IDS} more" if len(ids) > MAX_IDS else ""
        out["high"] = _todo(f"judge {', '.join(ids[:MAX_IDS])}{more}: PASS, FAIL or UNKNOWN, with reason")
        out["note_high"] = "high, critical or unrated advisories matched"
    elif complete:
        out["high"], out["note_high"] = "PASS", "no high or critical advisory, direct or transitive"
    return out


def _artifact(pkg: dict, ev: _Evidence) -> tuple[list[str], list[str], list[str]]:
    """Evidence ids for (integrity/provenance, maintenance) and the install script names."""
    integrity, upkeep, scripts = [], [], []
    facts = _dict(pkg.get("facts"))
    reg = _dict(facts.get("registry_version"))
    value = _dict(reg.get("value"))
    if value:
        digest = "publishes a digest" if value.get("integrity") else "publishes no digest"
        integrity.append(ev.add(f"The registry {digest} for this version", reg, "registry"))
        hooks = value.get("install_scripts")
        scripts = [_text(k) for k in _dict(hooks)]
        if value.get("install_script_risk"):
            integrity.append(ev.add(f"Installing runs code: {', '.join(scripts) or 'install hooks'}", reg, "registry"))
        flags = [name for name in ("deprecated", "yanked") if value.get(name)]
        published = _text(value.get("published_at"))[:10]
        upkeep.append(ev.add(f"This version{f' was published {published}' if published else ''} and is "
                             f"{' and '.join(flags) if flags else 'not marked deprecated or yanked'}", reg,
                             "registry"))
    prov = _dict(facts.get("provenance"))
    pv = _dict(prov.get("value"))
    if pv:
        verified = "reports it verified" if pv.get("depsdev_reports_verified") else "reports none verified"
        integrity.append(ev.add(
            f"Provenance not checked here; registry attestation: {_text(pv.get('registry_attestation_available')) or 'unknown'}; "
            f"deps.dev {verified}", prov, "registry"))
    return integrity, upkeep, scripts


def _repo_upkeep(repo: dict, ev: _Evidence) -> list[str]:
    refs = []
    facts = _dict(repo.get("facts"))
    info = _dict(facts.get("repository"))
    archived = _dict(info.get("archived"))
    if archived:
        pushed = _text(_dict(info.get("pushed_at")).get("value"))[:10]
        state = "archived" if archived.get("value") else "not archived"
        refs.append(ev.add(f"The repository is {state}{f'; last push {pushed}' if pushed else ''}", archived,
                           "github-rest"))
    commits = _dict(facts.get("recent_commits"))
    last = _text(_dict(commits.get("value")).get("last_meaningful_commit_at"))[:10]
    if last:
        refs.append(ev.add(f"Last commit by a person on the default branch: {last}", commits, "github-rest"))
    release = _dict(facts.get("latest_stable_release"))
    tag = _dict(release.get("value"))
    if tag:
        refs.append(ev.add(f"Latest stable release: {_text(tag.get('tag'))}, {_text(tag.get('published_at'))[:10]}",
                           release, "github-rest"))
    return refs


def _commit(pkg: dict, repo: dict, version: str) -> str | None:
    """A full commit SHA the audits tie to the candidate. The branch head is used only when there is no package."""
    found: list = []
    if version:
        dv = _dict(_value(pkg, "depsdev_version"))
        found += [_dict(p).get("commit") for p in _list(dv.get("slsa_provenances")) + _list(dv.get("attestations"))
                  if _dict(p).get("verified_by_depsdev")]
        found += [_dict(t).get("commit") for t in _list(_value(repo, "tags"))
                  if _text(_dict(t).get("name")) in (version, f"v{version}")]
    else:
        found.append(_dict(_value(repo, "recent_commits")).get("head_sha"))
    return next((s for s in found if isinstance(s, str) and re.fullmatch(r"[0-9a-f]{40}([0-9a-f]{24})?", s)), None)


def _repo_url(pkg: dict, repo: dict) -> str | None:
    info = _dict(_dict(repo.get("facts")).get("repository"))
    url = _dict(info.get("html_url")).get("value")
    if url:
        return url
    mapping = _dict(_value(pkg, "source_mapping"))
    url = _text(mapping.get("claimed_repository") or mapping.get("depsdev_source_repo"))
    url = re.sub(r"^git\+", "", url)
    url = re.sub(r"^(git|ssh)://(git@)?", "https://", url)
    url = re.sub(r"^(github\.com/)", r"https://\1", url)
    return re.sub(r"\.git$", "", url) if url.startswith(("https://", "http://")) else None


def _selected(pkg: dict, repo: dict, licence: str | None) -> dict:
    subject = _dict(pkg.get("subject"))
    info = _dict(_dict(repo.get("facts")).get("repository"))
    sc: dict = {"name": subject.get("name") or _dict(info.get("full_name")).get("value")
                or _todo("name of the chosen project")}
    version = _text(subject.get("version"))
    if pkg:
        sc["package"] = {"ecosystem": subject.get("ecosystem"), "name": subject.get("name"),
                         "version": version or _todo("exact version")}
        digest = _dict(_dict(_value(pkg, "registry_version")).get("integrity"))
        sha = digest.get("sri") or next(iter(_list(digest.get("sha256"))), None)
        if sha:
            sc["package"]["integrity"] = sha
        sc["source_mapping"] = "verified" if _dict(_value(pkg, "source_mapping")).get("verified") else "unverified"
    url = _repo_url(pkg, repo)
    if url:
        sc["source_repository"] = sc["repository_url"] = url  # repository_url is what recheck-decision reads
    commit = _commit(pkg, repo, version)
    if commit:
        sc["source_commit"] = commit
    elif not pkg:
        sc["source_commit"] = _todo("full commit SHA you reviewed")
    sc["license"] = licence or _todo("SPDX id, read from the licence file")
    return sc


def _unknowns(pkg: dict, repo: dict) -> list[str]:
    out: list[str] = []
    for doc in (pkg, repo):
        quality = _dict(doc.get("data_quality"))
        missing = [_text(x) for x in _list(quality.get("missing_fields"))]
        if missing:
            out.append(_cut(f"Missing data: {', '.join(missing)}", 160))
        out += [_cut(_text(x), 100) for x in _list(quality.get("coverage_limitations"))[:4]]
        for name, status in _dict(doc.get("providers")).items():
            state = _text(_dict(status).get("status"))
            if state != "ok":
                out.append(f"Provider {_text(name)}: {state or 'no status'}")
    return list(dict.fromkeys(out))[:10] or [_todo("what could not be established")]


def prefill(feature_id: str, decision: str, tier: str, package: dict | None, repo: dict | None, now: str) -> dict:
    """A record skeleton holding what the audits prove; every judgement is left as a ``TODO:`` string."""
    pkg, rep = _dict(package), _dict(repo)
    external = decision in EXTERNAL
    ev = _Evidence(now)
    licence, licence_refs = _licence(pkg, rep, ev)
    vulns = _vulnerabilities(pkg, ev) if pkg or external else {"refs": []}
    integrity, upkeep, scripts = _artifact(pkg, ev)
    upkeep += _repo_upkeep(rep, ev)

    gates: list[dict] = []
    if external:
        unlicensed = (_codes(pkg) | _codes(rep)) & {"LICENSE_UNKNOWN", "NO_LICENSE_DECLARED"}
        judge = _todo("PASS or FAIL, with evidence")
        rows = {
            "functional_compatibility": (judge, [], ""),
            "runtime_architecture": (judge, [], ""),
            "licensing_policy": ("UNKNOWN", licence_refs, "a source reports no usable licence") if unlicensed else
                                (_todo("PASS or FAIL against the project's licence policy"), licence_refs, ""),
            "known_vulnerability": (vulns["known"], vulns["refs"], vulns["note_known"]),
            "high_severity_vulnerability": (vulns["high"], vulns["refs"], vulns["note_high"]),
            "artifact_integrity": ("PENDING_VERIFICATION", integrity, "checked at adoption"),
            "malicious_behavior": (_todo("PASS, FAIL or UNKNOWN after reading the code that runs"), integrity,
                                   f"install scripts present: {', '.join(scripts) or 'yes'}; read them"
                                   if "INSTALL_SCRIPTS_PRESENT" in _codes(pkg) else ""),
            "maintenance_viability": (_todo("PASS, FAIL or UNKNOWN from the maintenance facts"), upkeep, ""),
        }
        for gate in GATES:
            result, refs, note = rows[gate]
            item = {"gate": gate, "result": result, "evidence": list(refs)}
            if note:
                item["note"] = note
            gates.append(item)

    if not ev.items:  # nothing was audited, so the decision rests on what the agent read
        ev.items.append({"id": "E1", "claim": _todo("the fact that decides this, in one sentence"),
                         "provider": "source", "source_url": _todo("file path or URL where you read it"),
                         "observed_at": now, "confidence": "high"})

    rec = {
        "schema_version": SCHEMA_VERSION,
        "feature_id": feature_id,
        "created_at": now,
        "risk_tier": tier,
        "decision": decision,
        "feature_brief": {"objective": _todo("the capability to build"),
                          "acceptance_criteria": [_todo("observable requirement")],
                          "constraints": _todo("language, platform, security, licensing")},
        "gate_results": gates,
        "evidence": ev.items,
        "risks": [_todo("remaining risks and how to reduce them")],
        "unknowns": _unknowns(pkg, rep),
        "rejected_candidates": [{"name": _todo("option not chosen"), "reason": _todo("why not")}],
        "search_scope": _todo("where you looked, and what was unavailable"),
        "implementation_plan": [_todo("ordered steps")],
        "verification_plan": [_todo("tests and checks to run afterwards")],
        "decision_rationale": _todo("why this option beats the others"),
    }
    if external:
        rec["selected_candidate"] = _selected(pkg, rep, licence)
    elif decision == "REUSE_INTERNAL":
        rec["selected_candidate"] = {"internal_paths": [_todo("path of the code to reuse")]}
    elif decision == "NO_GO":
        rec["blocking_conditions"] = [_todo("what would have to change")]
    return rec
