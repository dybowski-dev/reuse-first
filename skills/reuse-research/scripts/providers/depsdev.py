"""deps.dev v3 provider: package/version metadata, licenses, advisories, provenance claims, dependency graph."""

from __future__ import annotations

import urllib.parse

from lib.http import Http, ProviderError
from lib.identity import PackageId
from lib.model import Result, fact, to_utc_iso

API = "https://api.deps.dev/v3"
NAME = "deps.dev"
SUPPORTED = {"npm", "pypi", "cargo", "go", "maven", "nuget", "rubygems"}


def _q(s: str) -> str:
    return urllib.parse.quote(s, safe="")


def package(http: Http, result: Result, pkg: PackageId, ttl: float) -> dict | None:
    st = result.provider(NAME)
    if pkg.ecosystem not in SUPPORTED:
        st.not_supported_reason = f"deps.dev does not cover {pkg.ecosystem}"
        return None
    url = f"{API}/systems/{pkg.depsdev_system}/packages/{_q(pkg.name)}"
    try:
        r = http.get(st, "packages.get", url, ttl)
    except ProviderError:
        result.missing("depsdev.package")
        return None
    if not r.found:
        return {"found": False, "url": url, "fetched_at": r.fetched_at}
    versions = (r.data or {}).get("versions") or []
    default = next((v for v in versions if v.get("isDefault")), None)
    return {
        "found": True, "url": url, "fetched_at": r.fetched_at,
        "version_count": len(versions),
        "default_version": ((default or {}).get("versionKey") or {}).get("version"),
        "default_published_at": to_utc_iso((default or {}).get("publishedAt")),
        "recent_versions": [{"version": (v.get("versionKey") or {}).get("version"),
                             "published_at": to_utc_iso(v.get("publishedAt")),
                             "deprecated": v.get("isDeprecated")} for v in versions[-10:]],
    }


def version(http: Http, result: Result, pkg: PackageId, ttl: float) -> dict | None:
    st = result.provider(NAME)
    if pkg.ecosystem not in SUPPORTED:
        st.not_supported_reason = f"deps.dev does not cover {pkg.ecosystem}"
        return None
    url = f"{API}/systems/{pkg.depsdev_system}/packages/{_q(pkg.name)}/versions/{_q(pkg.version or '')}"
    try:
        r = http.get(st, "versions.get", url, ttl)
    except ProviderError:
        result.missing("depsdev.version")
        return None
    if not r.found:
        return {"found": False, "url": url, "fetched_at": r.fetched_at}
    d = r.data or {}
    related = []
    for rp in d.get("relatedProjects") or []:
        related.append({"project": (rp.get("projectKey") or {}).get("id"),
                        "relation_type": rp.get("relationType"),
                        "relation_provenance": rp.get("relationProvenance")})
    return {
        "found": True, "url": url, "fetched_at": r.fetched_at,
        "published_at": to_utc_iso(d.get("publishedAt")),
        "is_default": d.get("isDefault"),
        "is_deprecated": d.get("isDeprecated"),
        "licenses": d.get("licenses"),  # SPDX expressions as deps.dev normalised them
        "license_details": d.get("licenseDetails"),
        "advisory_keys": [a.get("id") for a in d.get("advisoryKeys") or []],
        "links": d.get("links") or [],
        "related_projects": related,
        "slsa_provenances": [{"source_repository": p.get("sourceRepository"), "commit": p.get("commit"),
                              "url": p.get("url"), "verified_by_depsdev": p.get("verified")}
                             for p in d.get("slsaProvenances") or []],
        "attestations": [{"type": a.get("type"), "source_repository": a.get("sourceRepository"),
                          "commit": a.get("commit"), "url": a.get("url"), "verified_by_depsdev": a.get("verified")}
                         for a in d.get("attestations") or []],
    }


def dependencies(http: Http, result: Result, pkg: PackageId, ttl: float) -> dict | None:
    """Resolved dependency graph for the exact version, or None when unavailable."""
    st = result.provider(NAME)
    if pkg.ecosystem not in SUPPORTED:
        return None
    url = (f"{API}/systems/{pkg.depsdev_system}/packages/{_q(pkg.name)}/versions/"
           f"{_q(pkg.version or '')}:dependencies")
    try:
        r = http.get(st, "versions.dependencies", url, ttl)
    except ProviderError as exc:
        if exc.http_status in (400, 501):
            result.limit(f"deps.dev has no resolved dependency graph for {pkg.ecosystem}")
        result.missing("depsdev.dependencies")
        return None
    if not r.found:
        result.missing("depsdev.dependencies")
        return None
    d = r.data or {}
    nodes = []
    for n in d.get("nodes") or []:
        vk = n.get("versionKey") or {}
        nodes.append({"name": vk.get("name"), "version": vk.get("version"), "relation": n.get("relation"),
                      "bundled": n.get("bundled"), "errors": n.get("errors") or []})
    return {
        "url": url, "fetched_at": r.fetched_at, "error": d.get("error") or None,
        "direct": [n for n in nodes if n["relation"] == "DIRECT"],
        "indirect": [n for n in nodes if n["relation"] == "INDIRECT"],
    }


def summarize_dependencies(dep: dict | None, url_fallback: str, at: str) -> dict:
    if dep is None:
        return fact(None, NAME, url_fallback, at, note="dependency graph unavailable")
    return fact({
        "direct_count": len(dep["direct"]),
        "indirect_count": len(dep["indirect"]),
        "direct": [f"{n['name']}@{n['version']}" for n in dep["direct"]][:50],
        "resolution_error": dep["error"],
    }, NAME, dep["url"], dep["fetched_at"], note="resolved by deps.dev, not by this project's lockfile")
