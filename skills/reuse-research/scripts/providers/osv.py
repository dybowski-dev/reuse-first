"""OSV provider: exact-version queries via /v1/querybatch (paginated) plus /v1/vulns/{id} details."""

from __future__ import annotations

import urllib.parse

from lib.cvss import base_score, severity_from_score
from lib.http import Http, ProviderError
from lib.identity import PackageId
from lib.model import Result, to_utc_iso

API = "https://api.osv.dev/v1"
NAME = "osv"
BATCH_MAX = 1000
DB_SEVERITY = {"CRITICAL": "critical", "HIGH": "high", "MODERATE": "medium", "MEDIUM": "medium", "LOW": "low"}


def query_batch(http: Http, result: Result, packages: list[PackageId], ttl: float) -> dict[str, list[str]] | None:
    """Return {package.display: [vuln ids]} or None if OSV could not be queried completely."""
    st = result.provider(NAME)
    out: dict[str, list[str]] = {p.display: [] for p in packages}
    for start in range(0, len(packages), BATCH_MAX):
        chunk = packages[start:start + BATCH_MAX]
        pending = [(p, None) for p in chunk]
        rounds = 0
        while pending:
            rounds += 1
            if rounds > 20:
                result.warnings.append("osv pagination exceeded 20 rounds; results truncated")
                return None
            queries = []
            for p, token in pending:
                q = {"package": {"name": p.name, "ecosystem": p.osv_ecosystem}, "version": p.version}
                if token:
                    q["page_token"] = token
                queries.append(q)
            try:
                r = http.post_json(st, "querybatch", f"{API}/querybatch", {"queries": queries}, ttl)
            except ProviderError as exc:
                result.warnings.append(f"osv querybatch failed: {exc}")
                return None
            results = (r.data or {}).get("results")
            if not isinstance(results, list) or len(results) != len(pending):
                result.warnings.append("osv querybatch returned a malformed result list")
                st.record("querybatch.shape", False, error="result count mismatch")
                return None
            nxt = []
            for (p, _), res in zip(pending, results):
                for v in (res or {}).get("vulns") or []:
                    if v.get("id") and v["id"] not in out[p.display]:
                        out[p.display].append(v["id"])
                if (res or {}).get("next_page_token"):
                    nxt.append((p, res["next_page_token"]))
            pending = nxt
    return out


def severity_of(vuln: dict) -> tuple[str, dict]:
    db = ((vuln.get("database_specific") or {}).get("severity") or "").upper()
    if db in DB_SEVERITY:
        return DB_SEVERITY[db], {"source": "database_specific.severity", "value": db}
    for s in vuln.get("severity") or []:
        if s.get("type") in ("CVSS_V3", "CVSS_V31", "CVSS_V30"):
            score = base_score(s.get("score", ""))
            if score is not None:
                return severity_from_score(score), {"source": "cvss_v3", "vector": s.get("score"), "score": score}
    for s in vuln.get("severity") or []:
        if s.get("score"):
            return "unknown", {"source": s.get("type"), "vector": s.get("score"),
                               "note": "severity not computed for this scoring system"}
    for aff in vuln.get("affected") or []:
        sev = ((aff.get("ecosystem_specific") or {}).get("severity") or "").upper()
        if sev in DB_SEVERITY:
            return DB_SEVERITY[sev], {"source": "affected.ecosystem_specific.severity", "value": sev}
    return "unknown", {"source": None}


def fixed_versions(vuln: dict, pkg: PackageId) -> list[str]:
    fixed = []
    for aff in vuln.get("affected") or []:
        p = aff.get("package") or {}
        if p.get("ecosystem") != pkg.osv_ecosystem:
            continue
        for rng in aff.get("ranges") or []:
            if rng.get("type") == "GIT":
                continue  # commit hashes are not installable versions
            for ev in rng.get("events") or []:
                if ev.get("fixed") and ev["fixed"] not in fixed:
                    fixed.append(ev["fixed"])
    return fixed


def details(http: Http, result: Result, vuln_id: str, ttl: float) -> dict | None:
    st = result.provider(NAME)
    url = f"{API}/vulns/{urllib.parse.quote(vuln_id, safe='')}"
    try:
        r = http.get(st, "vulns.get", url, ttl)
    except ProviderError:
        return None
    if not r.found:
        return None
    v = r.data or {}
    return {
        "id": v.get("id"),
        "aliases": v.get("aliases") or [],
        "summary": v.get("summary") or (v.get("details") or "")[:200],
        "published": to_utc_iso(v.get("published")),
        "modified": to_utc_iso(v.get("modified")),
        "withdrawn": to_utc_iso(v.get("withdrawn")),
        "references": [x.get("url") for x in (v.get("references") or [])][:5],
        "source_url": f"https://osv.dev/vulnerability/{v.get('id')}",
        "_raw": v,
        "_fetched_at": r.fetched_at,
    }
