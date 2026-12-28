"""Short text views of audit documents, written for an agent that has to decide, not for a parser.

Rules: every advisory id is printed, whatever could not be checked is named, and nothing is called safe. The full
document stays available with --format json.
"""

from __future__ import annotations

import re
import unicodedata

MAX_ADVISORIES = 60  # same as the policy's detail limit; more than this is a "do not use" either way
SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "unknown": 3, "low": 4, "info": 5}
# Findings already covered by a dedicated line below, or true of almost every package.
COVERED = {"KNOWN_VULNERABILITY", "TRANSITIVE_VULNERABILITY", "KNOWN_EXPLOITED_VULNERABILITY", "PROVENANCE_NOT_CHECKED",
           "SOURCE_MAPPING_UNVERIFIED", "PACKAGE_NOT_FOUND", "VULNERABILITY_DATA_UNAVAILABLE"}


def clean(text, limit: int = 120) -> str:
    """Registry text is written by strangers: one line, no control, bidi or zero-width characters, bounded."""
    out = "".join(" " if c.isspace() else c for c in str(text) if c.isspace() or unicodedata.category(c)[0] != "C")
    out = re.sub(r" +", " ", out).strip()
    return out if len(out) <= limit else out[:limit - 1].rstrip() + "…"


def _val(doc: dict, name: str):
    f = (doc.get("facts") or {}).get(name)
    return f.get("value") if isinstance(f, dict) else None


def _num(n) -> str:
    if not isinstance(n, (int, float)):
        return "?"
    for size, unit in ((1e9, "B"), (1e6, "M"), (1e3, "k")):
        if n >= size:
            return f"{n / size:.1f}".rstrip("0").rstrip(".") + unit
    return str(int(n))


def _day(iso) -> str | None:
    return str(iso)[:10] if iso else None


def _codes(doc: dict) -> set[str]:
    return {f["code"] for f in doc.get("findings") or []}


def _other_findings(doc: dict, skip: set[str]) -> list[str]:
    out = []
    for f in doc.get("findings") or []:
        if f["code"] not in skip:
            line = f"  {f['severity']}: {f['code']}. {clean(f['interpretation'], 170)}"
            if line not in out:
                out.append(line)
    return out


def _unknowns(doc: dict) -> list[str]:
    dq = doc.get("data_quality") or {}
    out = [f"provider {n} {p['status']}" for n, p in (doc.get("providers") or {}).items()
           if p["status"] in ("unavailable", "partial", "error")]
    out += [f"provider {n} answered from an old cache" for n, p in (doc.get("providers") or {}).items() if p.get("stale")]
    out += [clean(x, 60) for x in dq.get("missing_fields") or []]
    return out


def licence_of(doc: dict) -> str:
    lic = _val(doc, "license") or {}
    dd = [x for x in lic.get("depsdev") or [] if x and x.lower() not in ("non-standard", "unknown")]
    reg = lic.get("registry")
    reg = reg if isinstance(reg, str) else None
    if dd:
        return clean(" AND ".join(dd), 60)
    if reg:
        return clean(reg, 60)
    names = [c.split("::")[-1].strip() for c in lic.get("classifiers") or []]
    return clean(f"{names[0]} (classifier only)", 60) if names else "UNKNOWN"


def _advisory_lines(doc: dict) -> list[str]:
    v = _val(doc, "vulnerabilities")
    if v is None:
        return ["  advisories: NOT CHECKED (OSV unavailable). Do not treat this as clean; retry."]
    items = v.get("items") or []
    if not items:
        scope = f"this version and {v['queried_packages'] - 1} dependencies" if v.get("transitive_included") \
            else "this version only, dependencies not checked"
        return [f"  advisories: none in OSV ({scope})"]
    hot = [i for i in items if i.get("known_exploited")]
    if hot:
        exploited = "KNOWN EXPLOITED: " + ", ".join(i["ids"][0] for i in hot)
    elif v.get("kev_status") == "unknown":
        exploited = "exploitation status UNKNOWN"
    else:
        exploited = "none on the CISA exploited list" if v.get("kev_status") == "checked" else "no CVE to match against CISA"
    direct = [i for i in items if i["direct"]]
    out = [f"  advisories: {len(direct)} in this version, {len(items) - len(direct)} in dependencies; {exploited}"]
    by_pkg: dict[str, list[dict]] = {}
    for i in sorted(items, key=lambda i: (not i["direct"], SEV_RANK.get(i["severity"], 3))):
        by_pkg.setdefault(i["package"], []).append(i)
    left = MAX_ADVISORIES
    for pkg, group in by_pkg.items():
        if left <= 0:
            break
        out.append(f"    {pkg}")
        for i in group[:left]:
            cve = next((a for a in i.get("aliases") or [] if a.startswith("CVE-")), None)
            ids = i["ids"][0] + (f" {cve}" if cve else "")
            fixed = ", ".join(i.get("fixed_versions") or []) or "none listed"
            title = f"  {clean(i.get('summary') or '', 60)}" if i["direct"] else ""
            mark = " EXPLOITED" if i.get("known_exploited") else ""
            out.append(f"      {i['severity']}{mark}  {ids}  fixed: {fixed}{title}")
        left -= len(group)
    if len(items) > MAX_ADVISORIES:
        out.append(f"    ... {len(items) - MAX_ADVISORIES} more; see --format json")
    return out


def package(doc: dict) -> str:
    subj = doc["subject"]
    codes = _codes(doc)
    if {"PACKAGE_NOT_FOUND", "PACKAGE_VERSION_NOT_FOUND"} & codes:
        what = "this version does not exist" if "PACKAGE_VERSION_NOT_FOUND" in codes else "no such package"
        near = _val(doc, "similar_names") or []
        hint = f"\n  similar names: {', '.join(clean(n, 100) for n in near)} (check them before use)" if near else ""
        latest = _val(doc, "latest_version")
        hint += f"\n  latest version: {clean(latest, 40)}" if latest else ""
        return f"{subj['id']}  NOT FOUND: {what}. Do not install it.{hint}"
    reg, dd = _val(doc, "registry_version") or {}, _val(doc, "depsdev_version") or {}
    pub = _day(reg.get("published_at") or dd.get("published_at"))
    head = [subj["id"], f"licence {licence_of(doc)}"]
    if pub:
        head.append(f"published {pub}")
    latest = _val(doc, "latest_version")
    if latest and latest != subj.get("version"):
        head.append(f"latest is {clean(latest, 40)}")
    if reg.get("weekly_downloads") is not None:
        head.append(f"{_num(reg['weekly_downloads'])} downloads/week")
    lines = ["  ".join(head), *_advisory_lines(doc)]
    deps = _val(doc, "dependencies")
    if deps:
        lines.append(f"  dependencies: {deps.get('direct_count')} direct, {deps.get('indirect_count')} indirect")
    src = _val(doc, "source_mapping") or {}
    repo = src.get("depsdev_source_repo") or src.get("claimed_repository")
    if repo:
        lines.append(f"  source: {clean(repo, 100)} ({'attested' if src.get('verified') else 'claimed, not proven'})")
    lines += _other_findings(doc, COVERED)
    lines.append("  not checked: " + "; ".join(["signature of the artifact", *_unknowns(doc)]))
    return "\n".join(lines)


def lookup(doc: dict) -> str:
    if "PACKAGE_NOT_FOUND" in _codes(doc):
        return package(doc)
    reg, dd = _val(doc, "registry_package") or {}, _val(doc, "depsdev_package") or {}
    head = [doc["subject"]["id"], f"latest {clean(reg.get('latest') or dd.get('default_version') or '?', 40)}"]
    if reg.get("license"):
        head.append(f"licence {clean(reg['license'], 60)}")
    if reg.get("weekly_downloads") is not None:
        head.append(f"{_num(reg['weekly_downloads'])} downloads/week")
    if reg.get("total_downloads") is not None:
        head.append(f"{_num(reg['total_downloads'])} downloads")
    lines = ["  ".join(head)]
    if reg.get("summary"):
        lines.append(f"  {clean(reg['summary'])}")
    if reg.get("latest_deprecated"):
        lines.append("  DEPRECATED")
    lines.append("  not checked: " + "; ".join(["advisories, licence text, integrity (audit an exact version)",
                                                *_unknowns(doc)]))
    return "\n".join(lines)


def repo(doc: dict) -> str:
    sid = doc["subject"].get("canonical") or doc["subject"]["id"]
    if "REPO_NOT_FOUND" in _codes(doc):
        return f"{sid}  NOT FOUND: no such public repository"
    meta = (doc.get("facts") or {}).get("repository") or {}

    def m(key):
        f = meta.get(key)
        return f.get("value") if isinstance(f, dict) else None

    lic = m("license") or m("license_spdx")
    lic = lic.get("spdx_id") if isinstance(lic, dict) else lic
    head = [sid, f"licence {clean(lic, 60) if lic and lic != 'NOASSERTION' else 'UNKNOWN'}"]
    stars = m("stars") if m("stars") is not None else m("stargazers_count")
    if stars is not None:
        head.append(f"{_num(stars)} stars")
    if m("archived"):
        head.append("ARCHIVED")
    lines = ["  ".join(head)]
    commits, rel = _val(doc, "recent_commits") or {}, _val(doc, "latest_stable_release") or {}
    facts = []
    if commits.get("last_meaningful_commit_at"):
        facts.append(f"last real commit {_day(commits['last_meaningful_commit_at'])}")
    if rel.get("tag"):
        facts.append(f"latest release {clean(rel['tag'], 40)} ({_day(rel.get('published_at'))})")
    if commits.get("distinct_human_authors") is not None:
        share = commits.get("top_author_share")
        facts.append(f"{commits['distinct_human_authors']} authors in the last {commits.get('sampled')} commits"
                     + (f", top one wrote {share:.0%}" if isinstance(share, (int, float)) else ""))
    if facts:
        lines.append("  " + "; ".join(facts))
    if commits.get("head_sha"):
        lines.append(f"  head commit {commits['head_sha']}")
    lines += _other_findings(doc, {"SCORECARD_STALE"})
    lines.append("  not checked: " + "; ".join(["whether a published package was built from this repository",
                                                *_unknowns(doc)]))
    return "\n".join(lines)


def doctor(doc: dict) -> str:
    f = doc["facts"]
    reach = f["reachability"]
    down = [n for n, r in reach.items() if r.get("reachable") is False]
    rl = (reach.get("github-rest") or {}).get("rate_limit") or {}
    token = "with a token" if f["auth"]["github_token_present"] else "no token, 60 requests/hour"
    lines = [f"reuse-first {f['versions']['tool_version']}, Python {f['runtime']['python']}",
             "sources: " + ("all reachable" if not down else "NOT REACHABLE: " + ", ".join(down)),
             f"github: {rl.get('remaining', '?')} of {rl.get('limit', '?')} requests left ({token})"]
    if not f["cache"]["writable"]:
        lines.append(f"cache: {f['cache']['path']} is not writable, so every run asks the network again")
    return "\n".join(lines)


RENDER = {"package-audit": package, "package-lookup": lookup, "repo-audit": repo, "doctor": doctor}


def render(doc: dict) -> str | None:
    """Text for a document this module knows, else None (the caller then prints JSON)."""
    if "results" in doc:
        return "\n\n".join(render(r) or str(r) for r in doc["results"])
    if "error" in doc:
        who = (doc.get("subject") or {}).get("id") or doc.get("command") or "reuse-first"
        return f"{clean(who, 100)}  ERROR: {clean(doc['error'].get('message'), 400)}"
    fn = RENDER.get(doc.get("command"))
    return fn(doc) if fn else None
