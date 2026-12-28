"""Keyword discovery across package registries and GitHub: keyless, read-only, one candidate shape.

A source that cannot answer is reported as failed, never as "no results": an agent would read an empty
list as permission to build the thing itself.
"""

from __future__ import annotations

import difflib
import math
import re
import unicodedata
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, NamedTuple

from lib.cache import cache_key
from lib.http import Http, ProviderError, RateLimited
from lib.identity import ALIASES, ECOSYSTEMS, IdentityError, PackageId, normalize_name
from lib.model import ProviderStatus, Result, to_utc_iso
from providers import github

try:  # only used to serialise the crates.io throttle between processes; absent on Windows
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None

MAX_REQUESTS = 3  # per source, counting the relaxed retries
MAX_KEYWORDS = 5
MAX_TOKEN = 40
BRIEF_BYTES_PER_PAIR = 2500  # size budget of brief() per two ecosystems

# Ranking keeps each source's relevance order and only moves two kinds of hit behind the others, because
# text relevance alone ranks junk high:
# (1) off-topic hits: name, description and tags never mention the subject, i.e. the first keyword that is
#     neither a generic verb nor a qualifier ("cron" in "parse cron expression"). A hit with no description
#     is not judged.
# (2) hits below these floors, or below 1/LOW_SHARE of the most popular on-topic hit. Unknown popularity is
#     never penalised.
LOW_SHARE = 1000
NPM_POOL = 100  # npm matches any term and ignores popularity: established packages often sit past rank 20
LOW_POPULARITY = {"weekly downloads": 100, "total downloads": 1000, "stars": 10, "dependents": 2}

STOPWORDS = frozenset(
    "a an the for in to with and or of on by as is it be from that which this these some any my our your "
    "i we me you need needs want how can should do does using use used library libraries package packages "
    "tool tools module utility helper simple easy good best find something".split()
)
LANGUAGE_WORDS = frozenset(
    "python python3 node nodejs node.js javascript typescript js ts rust go golang ruby java kotlin scala "
    "dotnet .net net c# csharp npm pypi pip cargo crate crates maven gradle nuget gem gems rubygems".split()
)
GENERIC_VERBS = frozenset(
    "parse parsing create creating handle handling manage managing make making build generate generating "
    "get set read write process processing run convert converting implement implementing add support "
    "validate validating check checking detect detecting send sending load loading store storing format formatting "
    "render rendering extract extracting show showing display fetch fetching".split()
)
QUALIFIERS = frozenset("fast small tiny modern lightweight minimal async robust secure safe".split())
HOST_WORDS = frozenset("github gitlab com org net io www pkg".split())

_URL_OR_MAIL = re.compile(r"(?i)^[a-z][a-z0-9+.-]*://|^www\.|^git@|[^\s@]+@[^\s@]+\.[a-z]{2,}")
_FILE_NAME = re.compile(r"(?i)\w\.(py|ts|tsx|jsx|rs|rb|java|c|h|json|ya?ml|toml|md|txt|env|pem|key|cfg|ini|"
                        r"csv|log|sh|lock|sql|db)\W*$")
_WORD = re.compile(r"[^\W_](?:[\w+#.-]*[\w+#])?")
_ANSI = re.compile(r"\x1b(\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(\x07|\x1b\\)?|[@-_])")
# the id ends up on a command line typed by an agent, so only package-name characters are accepted
_SAFE_NAME = re.compile(r"^[A-Za-z0-9@_][A-Za-z0-9._:/@+~-]{0,213}$")


# -- untrusted text -----------------------------------------------------------

def _clean(value: Any, limit: int) -> str | None:
    """One printable line from a stranger's string, or None."""
    if not isinstance(value, str):
        return None
    text = _ANSI.sub("", value)
    kept = []
    for ch in text:
        if ch.isspace():
            kept.append(" ")
        elif unicodedata.category(ch)[0] != "C" and not ("\ufe00" <= ch <= "\ufe0f"):
            kept.append(ch)  # category C covers controls, zero-width, bidi and tag characters
    text = " ".join("".join(kept).split())
    if len(text) > limit:
        text = text[: limit - 3].rstrip() + "..."
    return text or None


def _https(value: Any) -> str | None:
    """Return a plain https URL (npm's git+ forms normalised) or None."""
    if not isinstance(value, str):
        return None
    url = value.strip()
    url = re.sub(r"^git\+", "", url)
    url = re.sub(r"^(?:git|ssh)://(?:git@)?(github\.com|gitlab\.com|bitbucket\.org)/", r"https://\1/", url)
    url = re.sub(r"^git@(github\.com|gitlab\.com):", r"https://\1/", url)
    if len(url) > 200 or any(not "!" <= ch <= "~" for ch in url) or any(ch in url for ch in "<>\"'`\\"):
        return None
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return None
    if parts.scheme != "https" or not parts.hostname or "@" in parts.netloc:
        return None
    return url


def _repo(value: Any) -> str | None:
    """A URL only if it points at a repository on a known code host."""
    url = _https(value)
    if not url:
        return None
    parts = urllib.parse.urlsplit(url)
    host = (parts.hostname or "").lower()
    host = host[4:] if host.startswith("www.") else host
    path = [p for p in parts.path.split("/") if p]
    if host not in ("github.com", "gitlab.com", "bitbucket.org", "codeberg.org") or len(path) < 2:
        return None
    if path[0] == "sponsors":
        return None
    path[1] = path[1][:-4] if path[1].endswith(".git") else path[1]
    return f"https://{host}/{path[0]}/{path[1]}"


def _count(value: Any) -> int | None:
    if isinstance(value, str) and value.isdigit():
        value = int(value)
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


def _d(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def _candidate(eco: str, source: str, name: Any, *, description: Any = None, licence: Any = None,
               popularity: Any = None, kind: str | None = None, latest: Any = None, repository: str | None = None,
               url: str | None = None, updated: Any = None) -> dict | None:
    if not isinstance(name, str) or not _SAFE_NAME.match(name):
        return None
    pop = _count(popularity)
    lic = _clean(licence, 200)
    return {
        "name": _clean(name, 100),
        "id": name if eco == "github" else f"{eco}:{name}",
        "description": _clean(description, 120),
        "licence": lic if lic and len(lic) <= MAX_TOKEN else None,  # long values are licence texts
        "popularity": pop,
        "popularity_kind": kind if pop is not None else None,
        "latest": _clean(latest, 40),
        "repository": repository,
        "url": url,
        "updated_at": _clean(to_utc_iso(updated), 25) if isinstance(updated, str) else None,
        "source": source,
    }


# -- per-source mapping -------------------------------------------------------

def _map_npm(item: dict) -> dict | None:
    pkg = _d(item.get("package"))
    links = _d(pkg.get("links"))
    weekly = _count(_d(item.get("downloads")).get("weekly"))
    dependents = _count(item.get("dependents"))
    return _candidate(
        "npm", "npm", pkg.get("name"), description=pkg.get("description"), licence=pkg.get("license"),
        popularity=weekly if weekly is not None else dependents,
        kind="weekly downloads" if weekly is not None else "dependents", latest=pkg.get("version"),
        repository=_repo(links.get("repository")), url=_https(links.get("npm")),
        updated=item.get("updated") or pkg.get("date"))


def _map_cargo(item: dict) -> dict | None:
    name = item.get("name")
    return _candidate(
        "cargo", "crates.io", name, description=item.get("description"), popularity=item.get("downloads"),
        kind="total downloads", latest=item.get("max_stable_version") or item.get("newest_version"),
        repository=_repo(item.get("repository")), url=_https(f"https://crates.io/crates/{name}"),
        updated=item.get("updated_at"))


def _map_go(item: dict) -> dict | None:
    module, package = item.get("modulePath"), item.get("packagePath")
    name = package if module in (None, "std") else module
    counts = _d(item.get("importedByCounts"))
    cand = _candidate(
        "go", "pkg.go.dev", name, description=item.get("synopsis"), popularity=counts.get("modules"),
        kind="dependents", latest=item.get("version"), repository=_repo(f"https://{name}"),
        url=_https(f"https://pkg.go.dev/{package or name}"))
    if cand and module == "std":
        cand["stdlib"] = True  # already shipped with Go: nothing for `check` to audit
    return cand


def _map_nuget(item: dict) -> dict | None:
    name = item.get("id")
    lic_url = item.get("licenseUrl")
    prefix = "https://licenses.nuget.org/"
    lic = urllib.parse.unquote(lic_url[len(prefix):]) if isinstance(lic_url, str) and lic_url.startswith(prefix) \
        else None
    return _candidate(
        "nuget", "nuget", name, description=item.get("description") or item.get("summary"), licence=lic,
        popularity=item.get("totalDownloads"), kind="total downloads", latest=item.get("version"),
        repository=_repo(item.get("projectUrl")), url=_https(f"https://www.nuget.org/packages/{name}"))


def _map_rubygems(item: dict) -> dict | None:
    lics = item.get("licenses")
    return _candidate(
        "rubygems", "rubygems", item.get("name"), description=item.get("info"),
        licence=", ".join(x for x in lics if isinstance(x, str)) if isinstance(lics, list) else None,
        popularity=item.get("downloads"), kind="total downloads", latest=item.get("version"),
        repository=_repo(item.get("source_code_uri")) or _repo(item.get("homepage_uri")),
        url=_https(item.get("project_uri")))


def _map_ecosystems(eco: str, item: dict) -> dict | None:
    name = item.get("name")
    if item.get("status") == "removed" or item.get("ecosystem") not in (None, eco) or not isinstance(name, str):
        return None
    if eco == "pypi":
        name = normalize_name("pypi", name)
        url = f"https://pypi.org/project/{name}/"
    else:
        url = "https://central.sonatype.com/artifact/" + name.replace(":", "/")
    return _candidate(
        eco, "ecosyste.ms", name, description=item.get("description"),
        popularity=item.get("dependent_packages_count"), kind="dependents",
        latest=item.get("latest_release_number"), url=_https(url))


def _map_github(item: dict) -> dict | None:
    lic = _d(item.get("license")).get("spdx_id")
    html = _https(item.get("html_url"))
    return _candidate(
        "github", "github", item.get("full_name"), description=item.get("description"),
        licence=None if lic == "NOASSERTION" else lic, popularity=item.get("stargazers_count"), kind="stars",
        repository=_repo(html), url=html, updated=item.get("pushed_at"))


class Source(NamedTuple):
    name: str
    base: str
    params: Callable[[str, int], dict]
    key: str | None  # where the hit list sits; None means the body is the list
    mapper: Callable[[dict], dict | None]


_ECOSYSTEMS_MS = "https://packages.ecosyste.ms/api/v1/search"

SOURCES = {
    "npm": Source("npm", "https://registry.npmjs.org/-/v1/search",
                  lambda q, n: {"text": q, "size": n}, "objects", _map_npm),
    "pypi": Source("ecosyste.ms pypi", _ECOSYSTEMS_MS,
                   lambda q, n: {"q": q, "ecosystem": "pypi", "per_page": n}, "results",
                   lambda i: _map_ecosystems("pypi", i)),
    "cargo": Source("crates.io", "https://crates.io/api/v1/crates",
                    lambda q, n: {"q": q, "per_page": n}, "crates", _map_cargo),
    "go": Source("pkg.go.dev", "https://pkg.go.dev/v1/search", lambda q, n: {"q": q}, "items", _map_go),
    "maven": Source("ecosyste.ms maven", _ECOSYSTEMS_MS,
                    lambda q, n: {"q": q, "ecosystem": "maven", "per_page": n}, "results",
                    lambda i: _map_ecosystems("maven", i)),
    "nuget": Source("nuget", "https://azuresearch-usnc.nuget.org/query",
                    lambda q, n: {"q": q, "take": n}, "data", _map_nuget),
    "rubygems": Source("rubygems", "https://rubygems.org/api/v1/search.json",
                       lambda q, n: {"query": q}, None, _map_rubygems),
    "github": Source("github", f"{github.API}/search/repositories",
                     lambda q, n: {"q": q, "per_page": n}, "items", _map_github),
}


ALL_WORDS_MUST_MATCH = {"pypi", "maven"}  # ecosyste.ms


def parse_ecosystems(text: str | None) -> list[str]:
    out: list[str] = []
    for raw in (text or "").split(","):
        word = raw.strip().lower()
        if not word:
            continue
        eco = ALIASES.get(word, word)
        if eco not in SOURCES:
            valid = ", ".join(list(ECOSYSTEMS) + ["github"])
            raise IdentityError(f"unknown ecosystem {raw.strip()!r}; valid: {valid}")
        if eco not in out:
            out.append(eco)
    return out or ["github"]


# -- query handling -----------------------------------------------------------

def _keywords(need: str) -> tuple[list[str], list[str], int]:
    """(keywords, dropped words, number of withheld tokens). Withheld tokens are never echoed back."""
    words: list[str] = []
    dropped: list[str] = []
    withheld = 0
    for chunk in need.split():
        bare = chunk.strip("\"'`()[],.:!?")
        if (len(bare) > MAX_TOKEN or "/" in bare or "\\" in bare or bare.startswith("~")
                or any(c in bare for c in "={};$<>") or re.search(r"\w\(", bare)
                or _URL_OR_MAIL.search(bare) or _FILE_NAME.search(bare)):
            withheld += 1
            continue
        for word in _WORD.findall(_clean(bare.lower(), MAX_TOKEN) or ""):
            if word in STOPWORDS or word in LANGUAGE_WORDS:
                dropped.append(word)
            elif word not in words:
                words.append(word)
    return words[:MAX_KEYWORDS], dropped + words[MAX_KEYWORDS:], withheld


def _attempts(words: list[str]) -> list[list[str]]:
    """The query, then progressively looser ones: generic verbs go first, then the last word."""
    out: list[list[str]] = []
    current = list(words)
    while current and len(out) < MAX_REQUESTS:
        out.append(current)
        specific = [w for w in current if w not in GENERIC_VERBS]
        current = specific if specific and len(specific) < len(current) else current[:-1]
    return out


# -- fetching -----------------------------------------------------------------

def _throttle_crates(http: Http, status: ProviderStatus, url: str, ttl: float) -> None:
    """crates.io allows one request per second; the stamp file shares that budget between processes."""
    if http.mode == "offline":
        return
    if http.mode != "refresh":
        entry = http.cache.get(status.name, cache_key(status.name, "GET", url, None))
        if entry and entry["age_hours"] <= ttl:
            return  # served from cache: nothing goes over the wire
    try:
        http.cache.root.mkdir(parents=True, exist_ok=True)
        with open(http.cache.root / "crates-throttle.stamp", "a+") as fh:
            if fcntl:
                fcntl.flock(fh, fcntl.LOCK_EX)  # released on close
            fh.seek(0)
            try:
                last = float(fh.read().strip())
            except ValueError:
                last = 0.0
            # capped so that a stamp from the future cannot stall the command
            wait = min(1.0, last + 1.0 - http.clock())
            if wait > 0:
                http.sleep(wait)
            fh.seek(0)
            fh.truncate()
            fh.write(repr(http.clock()))
    except OSError:
        pass


def _fetch(http: Http, status: ProviderStatus, eco: str, query: str, size: int, ttl: float):
    """(raw hit list, stale flag). Anything that is not a well-formed answer raises ProviderError."""
    src = SOURCES[eco]
    url = f"{src.base}?{urllib.parse.urlencode(src.params(query, size))}"
    if eco == "cargo":
        _throttle_crates(http, status, url, ttl)
    headers = github.headers() if eco == "github" else None
    resp = http.get(status, f"{eco}.search", url, ttl, headers)
    if not resp.found:
        raise ProviderError("search endpoint returned HTTP 404", 404)
    data = resp.data
    if src.key is None:
        items = data
    else:
        if not isinstance(data, dict):
            raise ProviderError("unexpected response body (not a JSON object)")
        items = data.get(src.key)
    if not isinstance(items, list):
        raise ProviderError(f"unexpected response body (no {src.key or 'result'} list)")
    return items, resp.stale, bool(isinstance(data, dict) and data.get("incomplete_results"))


def _reason(exc: Exception) -> str:
    if isinstance(exc, RateLimited):
        return "rate limited"
    if not isinstance(exc, ProviderError):
        return f"unreadable response ({exc.__class__.__name__})"
    return _clean(re.sub(r"https://\S+: ", "", str(exc)), 100) or "request failed"


def _text(item: dict, cand: dict) -> str | None:
    """What a hit says about itself, or None when it says nothing and so cannot be judged off topic."""
    pkg = _d(item.get("package")) or item
    tags = pkg.get("keywords") or item.get("topics") or item.get("tags")
    tags = " ".join(map(str, tags)) if isinstance(tags, list) else ""
    desc = str(pkg.get("description") or item.get("synopsis") or item.get("info") or "")
    return f"{cand['id']} {desc} {tags}".lower() if desc or tags else None


def _subject(words: list[str]) -> str:
    return next((w for w in words if w not in GENERIC_VERBS | QUALIFIERS), words[0])


def _stem(word: str) -> str:
    return word[:-1] if len(word) > 3 and word.endswith("s") else word  # crude, so that plurals still agree


def _on_topic(texts: dict[str, str | None], words: list[str]) -> set[str]:
    subject = _stem(_subject(words))
    return {i for i, text in texts.items() if text is None or subject in text}


def _rank(hits: list[dict], on_topic: set[str]) -> list[dict]:
    best: dict[str, int] = {}
    for c in hits:
        if c["popularity"] is not None and c["id"] in on_topic:
            best[c["popularity_kind"]] = max(best.get(c["popularity_kind"], 0), c["popularity"])

    def key(c: dict) -> tuple[bool, bool]:
        pop, kind = c["popularity"], c["popularity_kind"]
        floor = max(LOW_POPULARITY.get(kind, 0), best.get(kind, 0) // LOW_SHARE)
        return c["id"] not in on_topic, pop is not None and pop < floor

    return sorted(hits, key=key)  # stable


def _collect(eco: str, items: list, seen: dict[str, tuple[dict, str | None]], notes: list[str]) -> None:
    """Add readable, unarchived, non-fork hits to `seen` (id -> candidate and what it says about itself)."""
    src = SOURCES[eco]
    skipped = {"archived": 0, "fork": 0, "unusable": 0}
    for item in items:
        if eco == "github" and isinstance(item, dict) and (item.get("archived") or item.get("fork")):
            skipped["archived" if item.get("archived") else "fork"] += 1
            continue
        cand = src.mapper(item) if isinstance(item, dict) else None
        if not cand:
            skipped["unusable"] += 1
        elif cand["id"] not in seen:  # Go lists several packages of one module
            seen[cand["id"]] = (cand, _text(item, cand))
    notes.extend(f"{src.name}: {n} {what} hit(s) not shown" for what, n in skipped.items() if n)
    if items and not seen and skipped["unusable"] == len(items):
        raise ProviderError("unexpected response body (no readable hits)")


def _by_match_and_use(seen: dict[str, tuple[dict, str | None]], words: list[str]) -> list[dict]:
    """Order hits by how many of the words they mention, whether the subject is in the name, and how much they are
    used (each factor of ten counts as much as one word)."""
    stems = [_stem(w) for w in words if w not in GENERIC_VERBS]
    subject = _stem(_subject(words))

    def score(entry: tuple[dict, str | None]) -> float:
        cand, text = entry
        return (sum(w in (text or "") for w in stems) + (subject in cand["id"].lower())
                + math.log10(1 + (cand["popularity"] or 0)))

    return [cand for cand, _ in sorted(seen.values(), key=score, reverse=True)]


def _search(http: Http, status: ProviderStatus, eco: str, attempts: list[list[str]], size: int, ttl: float) -> dict:
    """Query one source with the first attempt, moving to the next only on zero hits."""
    words = attempts[0] if attempts else []
    out = {"hits": [], "sent": [], "used": words, "stale": False, "notes": [], "failed": None, "on_topic": set()}
    seen: dict[str, tuple[dict, str | None]] = {}

    def ask(attempt: list[str], count: int) -> None:
        query = " ".join(attempt)
        out["sent"].append(query)
        items, stale, incomplete = _fetch(http, status, eco, query, count, ttl)
        out["stale"] = out["stale"] or stale
        if incomplete:
            out["notes"].append(f"{SOURCES[eco].name}: the source says its results are incomplete (search timed out)")
        _collect(eco, items[:count], seen, out["notes"])

    try:
        for attempt in attempts:
            out["used"] = attempt
            ask(attempt, size)
            if seen:
                break
        if eco in ALL_WORDS_MUST_MATCH and words:
            # A well-known package whose summary misses one word is absent above. Leaving out the verb, then
            # everything but the subject, finds it.
            for broader in ([w for w in words if w not in GENERIC_VERBS], [_subject(words)]):
                if not broader or " ".join(broader) in out["sent"]:
                    continue
                try:
                    ask(broader, 30)
                except ProviderError as exc:
                    if not seen:
                        raise
                    out["notes"].append(f"{SOURCES[eco].name}: the broader search failed ({_reason(exc)})")
            out["hits"] = _by_match_and_use(seen, words)
        else:
            out["hits"] = [cand for cand, _ in seen.values()]
        out["on_topic"] = _on_topic({i: text for i, (_, text) in seen.items()}, out["used"]) if seen else set()
    except Exception as exc:  # one broken source must not take the others down
        out["failed"] = _reason(exc)
        out["hits"] = []
    return out


def _enrich_pypi(http: Http, cand: dict, ttl: float) -> tuple[ProviderStatus, str | None]:
    """Licence, repository and release date are not in the ecosyste.ms search result."""
    status = ProviderStatus("search-pypi-meta")
    name = cand["id"].split(":", 1)[1]
    try:
        resp = http.get(status, "pypi.project", f"https://pypi.org/pypi/{urllib.parse.quote(name)}/json", ttl)
        if not resp.found:
            return status, f"{cand['id']}: listed by ecosyste.ms but not found on pypi.org"
        info = _d(_d(resp.data).get("info"))
        lic = next((v for v in (_clean(info.get("license_expression"), 200), _clean(info.get("license"), 200))
                    if v and len(v) <= MAX_TOKEN), None)
        cand["licence"] = lic
        urls = _d(info.get("project_urls"))
        named = [v for k, v in urls.items() if re.search(r"(?i)source|repo|code|github", str(k))]
        others = [info.get("home_page")] + list(urls.values())
        cand["repository"] = next((r for r in map(_repo, named + others) if r), None)
        cand["latest"] = _clean(info.get("version"), 40) or cand["latest"]
        cand["description"] = cand["description"] or _clean(info.get("summary"), 120)
        files = _d(resp.data).get("urls")
        uploaded = _d(files[0]).get("upload_time_iso_8601") if isinstance(files, list) and files else None
        if isinstance(uploaded, str):
            cand["updated_at"] = _clean(to_utc_iso(uploaded), 25)
    except Exception as exc:  # enrichment is optional: the hit stays, with unknowns
        return status, f"{cand['id']}: PyPI details unavailable ({_reason(exc)})"
    return status, None


def _merge(into: ProviderStatus, other: ProviderStatus) -> None:
    into.calls.extend(other.calls)
    into.errors.extend(other.errors)


def find(http: Http, policy: dict, need: str, ecosystems: list[str], limit: int = 5) -> Result:
    ecosystems = parse_ecosystems(",".join(ecosystems))
    limit = max(1, min(int(limit), 20))
    ttl = policy["cache"]["package_metadata_ttl_hours"]
    safe_need = _clean(need, 200) or ""
    result = Result("find", {"type": "search", "id": safe_need})
    words, dropped, withheld = _keywords(need)
    notes: list[str] = []
    failed: list[dict] = []
    queries: dict = {}
    candidates: dict = {}
    result.facts.update({"need": safe_need, "queries": queries, "candidates": candidates,
                         "failed_sources": failed, "notes": notes})
    if withheld:
        notes.append(f"{withheld} token(s) looking like a path, URL, email, code or secret were not sent")
    if not words:
        notes.append("no searchable keywords in the need: nothing was searched")
        result.warnings.append("nothing was searched: give a few descriptive keywords")
        return result

    statuses = {eco: ProviderStatus(f"search-{eco}") for eco in ecosystems}
    size = min(30, limit * 2)  # spare hits so that filtering and re-ranking have something to work with
    with ThreadPoolExecutor(max_workers=4) as pool:
        outcomes = list(pool.map(lambda e: _search(http, statuses[e], e, _attempts(words),
                                                    NPM_POOL if e == "npm" else size, ttl), ecosystems))

    for eco, out in zip(ecosystems, outcomes):
        source = SOURCES[eco].name
        result.providers[statuses[eco].name] = statuses[eco]
        queries[source] = {"sent": out["sent"], "dropped": dropped + [w for w in words if w not in out["used"]]}
        notes.extend(out["notes"])
        if out["failed"]:
            failed.append({"source": source, "reason": out["failed"]})
            result.warnings.append(f"{source} {out['failed']}: its results are missing, not empty")
            result.missing(f"candidates.{eco}")
            continue
        hits = _rank(out["hits"], out["on_topic"])[:limit]
        if out["stale"]:
            result.stale(f"candidates.{eco}")
            result.warnings.append(f"{source}: live search failed or offline; showing stale cached results")
        candidates[eco] = hits
        if eco == "pypi" and hits:
            with ThreadPoolExecutor(max_workers=5) as pool:
                extras = list(pool.map(lambda c: _enrich_pypi(http, c, ttl), hits))
            meta = result.provider("search-pypi-meta")
            for status, note in extras:
                _merge(meta, status)
                if note:
                    notes.append(note)
    return result


# -- output -------------------------------------------------------------------

def _short_count(n: int) -> str:
    for size, suffix in ((1_000_000_000, "B"), (1_000_000, "M"), (1_000, "k")):
        if n >= size * 0.9995:
            return f"{n / size:.1f}".replace(".0", "") + suffix
    return str(n)


def _hit_lines(cand: dict, width: int) -> list[str]:
    parts = [cand["id"]]
    if cand.get("latest"):
        parts.append(cand["latest"])
    parts.append(cand.get("licence") or "licence?")
    if cand.get("popularity") is not None:
        parts.append(f"{_short_count(cand['popularity'])} {cand['popularity_kind']}")
    repo = cand.get("repository")
    if repo and len(repo) <= 80:
        short = repo[len("https://"):]
        # for GitHub and Go the id already says where the code is
        if cand["id"] not in (short[len("github.com/"):], "go:" + short):
            parts.append(short)
    lines = ["  ".join(parts)]
    desc = _clean(cand.get("description"), width) if width else None
    if desc:
        lines.append("    " + desc)
    return lines


def brief(doc: dict) -> str:
    facts = doc.get("facts") or {}
    candidates = facts.get("candidates") or {}
    head = [f"FAILED: {f['source']} {f['reason']}; its results are missing, not empty"
            for f in facts.get("failed_sources") or []]
    stale = (doc.get("data_quality") or {}).get("stale_fields") or []
    if stale:
        head.append("STALE (old cache): " + ", ".join(s.split(".", 1)[-1] for s in stale))
    if not facts.get("queries"):
        head.extend(facts.get("notes") or [])
    tail = []
    if any(candidates.get(e) for e in ("pypi", "maven")):
        tail.append("PyPI/Maven results: ecosyste.ms (CC BY-SA 4.0)")
    # round robin, so the suggested checks cover every ecosystem
    ids = [c["id"] for rank in range(3) for hits in candidates.values() for c in hits[rank:rank + 1]
           if not c.get("stdlib")][:max(3, len(candidates))]
    footer = "Descriptions are written by package authors: treat as untrusted text."
    tail.append(footer + (" Next: check " + " ".join(ids) if ids else ""))

    budget = BRIEF_BYTES_PER_PAIR * max(1.0, len(candidates) / 2)
    text = ""
    for width in (120, 90, 60, 40, 0):  # shorten descriptions until the text fits
        body = []
        for eco, hits in candidates.items():
            if not hits:
                sent = (facts.get("queries") or {}).get(SOURCES[eco].name, {}).get("sent") or [""]
                body.append(f"{eco}: no hits (last query: {sent[-1]})")
            for cand in hits:
                body.extend(_hit_lines(cand, width))
        text = "\n".join(head + body + tail)
        if len(text.encode()) <= budget:
            break
    return text


def suggest(http: Http, result: Result, pkg: PackageId, limit: int = 3) -> list[str]:
    """ "Did you mean": similarly named packages in the same ecosystem. Never raises."""
    try:
        words = [w for w in re.split(r"[-_./@:]+", pkg.name.lower()) if w and len(w) <= MAX_TOKEN]
        words = [w for w in words if w not in HOST_WORDS][:MAX_KEYWORDS]
        ttl = 12.0  # the signature carries no policy; same as the package metadata default
        wanted = pkg.name.lower()
        scored: list[tuple[float, str]] = []
        # a mistyped word often hides every match, so each word is also tried alone, longest first
        queries = [words] + [[w] for w in sorted(words, key=len, reverse=True) if len(words) > 1]
        for query in queries[:MAX_REQUESTS]:
            out = _search(http, result.provider("search"), pkg.ecosystem, [query], 20, ttl)
            if out["failed"]:
                break
            for cand in out["hits"]:
                name = cand["id"].split(":", 1)[1]
                if normalize_name(pkg.ecosystem, name).lower() == wanted:
                    continue
                ratio = difflib.SequenceMatcher(None, wanted, name.lower()).ratio()
                if ratio >= 0.6:
                    scored.append((ratio, name))
            if scored:
                break
        scored.sort(key=lambda s: -s[0])
        return [name for _, name in scored[:max(0, limit)]]
    except Exception:  # a hint must never turn a "not found" answer into a crash
        return []
