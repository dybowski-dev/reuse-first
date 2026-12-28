"""GitHub REST provider (read-only, documented endpoints only)."""

from __future__ import annotations

import os
import re

from lib.http import Http, ProviderError
from lib.model import Result, days_between, fact, finding, to_utc_iso

API = "https://api.github.com"
NAME = "github-rest"

BOT_NAMES = re.compile(r"(\[bot\]$|^dependabot|^renovate|^github-actions|^pre-commit-ci|^greenkeeper|^snyk-bot)", re.I)
CHORE_MSG = re.compile(
    r"^(chore\(deps[^)]*\)|build\(deps[^)]*\)|fix\(deps[^)]*\)|bump |update dependency|"
    r"merge pull request #\d+ from [^/]+/(dependabot|renovate)|\[pre-commit\.ci\]|auto-?format|update .*lock)", re.I)
MANIFESTS = {"package.json", "pyproject.toml", "setup.py", "setup.cfg", "Cargo.toml", "go.mod", "pom.xml",
             "build.gradle", "build.gradle.kts", "Gemfile", "composer.json", "mix.exs", "Package.swift"}
BUILD_FILES = {"setup.py", "build.rs", "Makefile", "GNUmakefile", "CMakeLists.txt", "install.sh", "configure",
               "build.sh", "meson.build", "Dockerfile", "justfile"}
SECURITY_FILES = {"security.md", "security.txt", "security.rst"}


def token() -> str | None:
    return os.environ.get("REUSE_INTEL_GITHUB_TOKEN") or os.environ.get("GITHUB_TOKEN") or None


def headers() -> dict:
    h = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    t = token()
    if t:
        h["Authorization"] = f"Bearer {t}"
    return h


def _is_bot(commit: dict) -> bool:
    author = commit.get("author") or {}
    if author.get("type") == "Bot":
        return True
    login = author.get("login") or ""
    name = ((commit.get("commit") or {}).get("author") or {}).get("name") or ""
    return bool(BOT_NAMES.search(login) or BOT_NAMES.search(name))


def _last_page(link: str | None) -> int | None:
    if not link:
        return None
    m = re.search(r'[?&]page=(\d+)>;\s*rel="last"', link)
    return int(m.group(1)) if m else None


def collect(http: Http, result: Result, repo: str, policy: dict) -> dict | None:
    """Fill ``result`` with repository facts and findings. Returns the raw repo object or None."""
    st = result.provider(NAME)
    ttl = policy["cache"]
    rd = policy["research"]
    subj = f"github:{repo}"
    base = f"{API}/repos/{repo}"
    h = headers()
    if not token():
        result.limit("GitHub API unauthenticated (60 requests/hour); set REUSE_INTEL_GITHUB_TOKEN to a read-only token")

    try:
        r = http.get(st, "repos.get", base, ttl["repository_metadata_ttl_hours"], h)
    except ProviderError as exc:
        result.warnings.append(f"github repository metadata unavailable: {exc}")
        for field in ("repository", "stars", "license", "archived", "created_at", "pushed_at"):
            result.missing(f"github.{field}")
        return None
    if not r.found:
        result.add(finding("REPO_NOT_FOUND", "high", subj, {"url": base, "http_status": 404},
                           "Repository does not exist or is not visible with the current credentials.",
                           required_action="Verify the canonical repository identity before evaluating further."))
        return None
    if r.stale:
        result.stale("github.repository")
    d = r.data or {}
    at = r.fetched_at
    src = d.get("url") or base

    def f(value, url=src, **kw):
        return fact(value, NAME, url, at, **kw)

    full_name = d.get("full_name")
    lic = (d.get("license") or {})
    spdx = lic.get("spdx_id") if lic else None
    result.facts["repository"] = {
        "full_name": f(full_name),
        "id": f(d.get("id")),
        "html_url": f(d.get("html_url")),
        "owner": f((d.get("owner") or {}).get("login")),
        "owner_type": f((d.get("owner") or {}).get("type")),
        "description": f(d.get("description")),
        "visibility": f(d.get("visibility")),
        "fork": f(d.get("fork")),
        "parent": f(((d.get("parent") or {}).get("full_name")) if d.get("fork") else None),
        "archived": f(d.get("archived")),
        "disabled": f(d.get("disabled")),
        "stars": f(d.get("stargazers_count")),
        "forks": f(d.get("forks_count")),
        "subscribers": f(d.get("subscribers_count")),  # real watchers; watchers_count is a stars alias
        "open_issues_and_prs": f(d.get("open_issues_count")),
        "topics": f(d.get("topics")),
        "primary_language": f(d.get("language")),
        "created_at": f(to_utc_iso(d.get("created_at"))),
        "updated_at": f(to_utc_iso(d.get("updated_at"))),
        "pushed_at": f(to_utc_iso(d.get("pushed_at"))),
        "default_branch": f(d.get("default_branch")),
        "size_kb": f(d.get("size")),
        "license_spdx": f(spdx if spdx not in (None, "NOASSERTION") else None,
                          detected_as=spdx, note="GitHub license detection; verify against the license text"),
        "homepage": f(d.get("homepage") or None),
    }
    if full_name and full_name.lower() != repo.lower():
        result.add(finding("REPO_RENAMED_OR_REDIRECTED", "medium", subj,
                           {"requested": repo, "canonical": full_name},
                           "The requested name redirects to another repository. Check for renames, transfers or "
                           "look-alike names before trusting the identity.", required_action="Use the canonical name."))
    canonical = full_name or repo
    subj = f"github:{canonical}"
    base = f"{API}/repos/{canonical}"

    if d.get("archived"):
        result.add(finding("REPO_ARCHIVED", "high", subj, {"archived": True},
                           "Archived: no upstream fixes. Acceptable only when porting/owning the code internally."))
    if d.get("disabled"):
        result.add(finding("REPO_DISABLED", "high", subj, {"disabled": True}, "Repository is disabled by GitHub."))
    if d.get("fork"):
        result.add(finding("REPO_IS_FORK", "medium", subj, {"parent": (d.get("parent") or {}).get("full_name")},
                           "This is a fork; compare with the upstream project and prefer it unless the fork is the "
                           "maintained line."))
    if spdx is None:
        result.add(finding("NO_LICENSE_DECLARED", "high", subj, {"license": None},
                           "No license detected. Treat as UNKNOWN (all rights reserved), never as permissive.",
                           status="unknown", required_action="Read the repository tree for license text; "
                           "no copying/vendoring without a valid permission basis."))
    elif spdx == "NOASSERTION":
        result.add(finding("LICENSE_UNRECOGNIZED", "medium", subj, {"detected_as": "NOASSERTION"},
                           "GitHub found a license file it could not classify. Read it.", status="unknown"))

    stars = d.get("stargazers_count")
    if isinstance(stars, int):
        band = "low" if stars < rd["star_bands"]["low"] else (
            "moderate" if stars < rd["star_bands"]["established"] else "established")
        result.facts["repository"]["popularity_band"] = f(band, note="popularity signal only, never a trust gate")
        if band == "low":
            result.add(finding("LOW_POPULARITY_SIGNAL", "info", subj, {"stars": stars},
                               "Limited popularity evidence: increase scrutiny and corroborate (downloads, "
                               "dependents, known users). Not a rejection reason."))
    age = days_between(to_utc_iso(d.get("created_at")), result.collected_at)
    result.facts["repository"]["age_days"] = f(age)
    md = rd["maturity_days"]
    if age is not None and age < md["new_project"]:
        result.add(finding("NEW_PROJECT", "medium", subj, {"age_days": age},
                           "Repository is very new: require elevated verification of releases and maintainers."))
    elif age is not None and age < md["established_project"]:
        result.add(finding("DEVELOPING_PROJECT", "low", subj, {"age_days": age},
                           "Repository is under a year old: inspect release and maintainer evidence."))

    _languages(http, result, base, h, ttl)
    _releases(http, result, base, h, ttl, subj)
    _commits(http, result, base, h, ttl, subj, rd, d.get("pushed_at"))
    _contributors(http, result, base, h, ttl)
    _tree(http, result, base, h, ttl, subj)
    _advisories(http, result, base, h, ttl, subj)
    return d


def _languages(http, result, base, h, ttl):
    st = result.provider(NAME)
    try:
        r = http.get(st, "repos.languages", f"{base}/languages", ttl["repository_metadata_ttl_hours"], h)
    except ProviderError:
        result.missing("github.languages")
        return
    total = sum((r.data or {}).values()) or 0
    shares = {k: round(v / total, 3) for k, v in (r.data or {}).items()} if total else {}
    result.facts["languages"] = fact(shares or None, NAME, f"{base}/languages", r.fetched_at)


def _releases(http, result, base, h, ttl, subj):
    st = result.provider(NAME)
    rel_url = f"{base}/releases?per_page=10"
    tag_url = f"{base}/tags?per_page=10"
    releases = tags = None
    try:
        r = http.get(st, "repos.releases", rel_url, ttl["releases_ttl_hours"], h)
        releases = [x for x in (r.data or []) if not x.get("draft")]
        result.facts["releases"] = fact([{
            "tag": x.get("tag_name"), "published_at": to_utc_iso(x.get("published_at")),
            "prerelease": x.get("prerelease"), "assets": len(x.get("assets") or []),
        } for x in releases], NAME, rel_url, r.fetched_at)
        stable = [x for x in releases if not x.get("prerelease")]
        latest = stable[0] if stable else None
        result.facts["latest_stable_release"] = fact(
            {"tag": latest.get("tag_name"), "published_at": to_utc_iso(latest.get("published_at"))} if latest else None,
            NAME, rel_url, r.fetched_at)
    except ProviderError:
        result.missing("github.releases")
    try:
        r = http.get(st, "repos.tags", tag_url, ttl["releases_ttl_hours"], h)
        tags = r.data or []
        result.facts["tags"] = fact([{"name": t.get("name"), "commit": (t.get("commit") or {}).get("sha")}
                                     for t in tags], NAME, tag_url, r.fetched_at,
                                    note="tag-to-commit mapping is mutable; pin the commit SHA")
    except ProviderError:
        result.missing("github.tags")
    if releases == [] and tags == []:
        result.add(finding("NO_RELEASES_OR_TAGS", "medium", subj, {"releases": 0, "tags": 0},
                           "No release discipline visible. Consumption would be by pinned commit; check whether "
                           "the project is meant to be consumed as a package (registry) instead."))


def _commits(http, result, base, h, ttl, subj, rd, pushed_at):
    st = result.provider(NAME)
    url = f"{base}/commits?per_page=30"
    try:
        r = http.get(st, "repos.commits", url, ttl["releases_ttl_hours"], h)
    except ProviderError:
        result.missing("github.recent_commits")
        return
    commits = r.data or []
    if not commits:
        result.facts["recent_commits"] = fact(None, NAME, url, r.fetched_at, note="no commits returned")
        return
    meaningful = [c for c in commits if not _is_bot(c)
                  and not CHORE_MSG.search(((c.get("commit") or {}).get("message") or "").splitlines()[0] if
                                           (c.get("commit") or {}).get("message") else "")]
    authors: dict[str, int] = {}
    for c in meaningful:
        who = (c.get("author") or {}).get("login") or ((c.get("commit") or {}).get("author") or {}).get("email") \
            or "unknown"
        authors[who] = authors.get(who, 0) + 1

    def cdate(c):
        return to_utc_iso(((c.get("commit") or {}).get("committer") or {}).get("date"))

    last_meaningful = cdate(meaningful[0]) if meaningful else None
    result.facts["recent_commits"] = fact({
        "sampled": len(commits),
        "head_sha": commits[0].get("sha"),
        "head_date": cdate(commits[0]),
        "bot_or_chore": len(commits) - len(meaningful),
        "meaningful": len(meaningful),
        "last_meaningful_commit_at": last_meaningful,
        "distinct_human_authors": len(authors),
        "top_author_share": round(max(authors.values()) / len(meaningful), 2) if meaningful else None,
    }, NAME, url, r.fetched_at, note="default branch, most recent 30 commits only")

    stale_days = rd["maturity_days"]["stale_activity_warning"]
    ref_date = last_meaningful
    if ref_date is None:
        result.add(finding("BOT_DOMINATED_ACTIVITY", "medium", subj,
                           {"sampled": len(commits), "meaningful": 0},
                           "All sampled recent commits are bot/dependency/format chores; last meaningful human "
                           "activity is older than the sample and unknown.", status="unknown"))
        ref_date = to_utc_iso(pushed_at)
    since = days_between(ref_date, result.collected_at)
    if since is not None and since >= stale_days:
        result.add(finding("STALE_ACTIVITY", "medium", subj, {"days_since_meaningful_activity": since,
                                                              "reference": ref_date},
                           "No meaningful activity for over the stale threshold. Not a rejection for stable, "
                           "low-churn software; establish whether fixes would still ship."))
    share = rd.get("single_author_share_warning", 0.8)
    if meaningful and len(meaningful) >= 5 and max(authors.values()) / len(meaningful) >= share:
        result.add(finding("SINGLE_MAINTAINER_CONCENTRATION", "low", subj,
                           {"top_author_share": round(max(authors.values()) / len(meaningful), 2),
                            "sampled_meaningful_commits": len(meaningful)},
                           "Recent work is concentrated in one person (bus factor). Weigh against required "
                           "maintenance horizon."))


def _contributors(http, result, base, h, ttl):
    st = result.provider(NAME)
    url = f"{base}/contributors?per_page=1&anon=0"
    try:
        r = http.get(st, "repos.contributors", url, ttl["releases_ttl_hours"], h)
    except ProviderError:
        result.missing("github.contributors")
        return
    last = _last_page(r.headers.get("link"))
    count = last if last is not None else (len(r.data) if isinstance(r.data, list) else None)
    result.facts["contributor_count"] = fact(count, NAME, url, r.fetched_at,
                                             note="non-anonymous contributors with commits on the default branch")


def _listing(http, st, url, h, ttl):
    r = http.get(st, "repos.contents", url, ttl["repository_metadata_ttl_hours"], h)
    if not r.found or not isinstance(r.data, list):
        return [] if not r.found else None
    return [x.get("name") for x in r.data if isinstance(x, dict)]


def _tree(http, result, base, h, ttl, subj):
    st = result.provider(NAME)
    try:
        root = _listing(http, st, f"{base}/contents/", h, ttl)
        dotgh = _listing(http, st, f"{base}/contents/.github", h, ttl)
    except ProviderError:
        result.missing("github.tree")
        result.missing("github.security_policy")
        return
    if root is None:
        result.missing("github.tree")
        return
    at = result.collected_at
    names = set(root)
    result.facts["root_manifests"] = fact(sorted(names & MANIFESTS), NAME, f"{base}/contents/", at,
                                          note="package association evidence only; mapping is unverified")
    result.facts["root_build_files"] = fact(sorted(names & BUILD_FILES), NAME, f"{base}/contents/", at,
                                            note="inspect before any build/install; never execute during research")
    lic_files = sorted(n for n in names if re.match(r"(?i)^(licen[cs]e|copying|unlicense|notice)", n))
    result.facts["license_files"] = fact(lic_files, NAME, f"{base}/contents/", at)
    sec = any(n.lower() in SECURITY_FILES for n in names) or any(n.lower() in SECURITY_FILES for n in (dotgh or []))
    result.facts["security_policy_file"] = fact(sec, NAME, f"{base}/contents/", at,
                                                note="checked repository root and .github/ only")
    result.facts["has_workflows"] = fact("workflows" in (dotgh or []) if dotgh is not None else None, NAME,
                                         f"{base}/contents/.github", at)
    if not sec:
        result.add(finding("NO_SECURITY_POLICY_FILE", "low", subj, {"checked": ["/", ".github/"]},
                           "No SECURITY policy file found in root/.github (docs/ not checked); cross-check the "
                           "Scorecard Security-Policy result."))


def _advisories(http, result, base, h, ttl, subj):
    st = result.provider(NAME)
    url = f"{base}/security-advisories?per_page=30&state=published"
    try:
        r = http.get(st, "repos.security_advisories", url, ttl["repository_metadata_ttl_hours"], h)
    except ProviderError:
        result.missing("github.security_advisories")
        return
    if not r.found:
        result.facts["repository_advisories"] = fact(None, NAME, url, r.fetched_at, note="endpoint not available")
        return
    items = [{"ghsa_id": a.get("ghsa_id"), "cve_id": a.get("cve_id"), "severity": a.get("severity"),
              "published_at": to_utc_iso(a.get("published_at")), "summary": a.get("summary")}
             for a in (r.data or [])]
    result.facts["repository_advisories"] = fact(items, NAME, url, r.fetched_at,
                                                 note="advisories published by the maintainers; their presence "
                                                 "shows a disclosure process, not that the project is unsafe")
