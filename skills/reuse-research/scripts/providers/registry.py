"""Official registry adapters (npm, PyPI, crates.io). Normalised to one shape; other ecosystems -> not_supported."""

from __future__ import annotations

import urllib.parse

from lib.http import Http, ProviderError
from lib.identity import PackageId
from lib.model import Result, to_utc_iso

NAME = "registry"
INSTALL_HOOKS = ("preinstall", "install", "postinstall", "prepare")


def _q(s: str) -> str:
    return urllib.parse.quote(s, safe="@") if not s.startswith("@") else "@" + urllib.parse.quote(s[1:], safe="")


def _empty(found: bool | None, url: str | None, fetched_at: str | None) -> dict:
    return {
        "found": found, "url": url, "fetched_at": fetched_at, "registry": None,
        "license": None, "repository_url": None, "published_at": None,
        "deprecated": None, "yanked": None, "maintainers": None,
        "install_scripts": None, "install_script_risk": None,
        "integrity": None, "artifacts": None,
        "attestation_available": None, "attestation_url": None,
        "weekly_downloads": None, "total_downloads": None,
    }


def version(http: Http, result: Result, pkg: PackageId, policy: dict) -> dict | None:
    st = result.provider(NAME)
    ttl = policy["cache"]["package_metadata_ttl_hours"]
    try:
        if pkg.ecosystem == "npm":
            return _npm(http, result, pkg, ttl)
        if pkg.ecosystem == "pypi":
            return _pypi(http, result, pkg, ttl, policy["cache"]["provenance_ttl_hours"])
        if pkg.ecosystem == "cargo":
            return _cargo(http, result, pkg, ttl)
    except ProviderError as exc:
        result.warnings.append(f"registry metadata unavailable: {exc}")
        result.missing("registry.version")
        return None
    st.not_supported_reason = f"no registry adapter for {pkg.ecosystem}; relying on deps.dev and OSV"
    result.limit(f"registry adapter not implemented for {pkg.ecosystem}: integrity digest and install-script "
                 "facts must be checked manually")
    return None


def lookup(http: Http, result: Result, pkg: PackageId, policy: dict) -> dict | None:
    st = result.provider(NAME)
    ttl = policy["cache"]["package_metadata_ttl_hours"]
    try:
        if pkg.ecosystem == "npm":
            url = f"https://registry.npmjs.org/{_q(pkg.name)}"
            r = http.get(st, "npm.packument", url, ttl, {"Accept": "application/vnd.npm.install-v1+json"})
            if not r.found:
                return {"found": False, "url": url}
            d = r.data or {}
            latest = (d.get("dist-tags") or {}).get("latest")
            lv = (d.get("versions") or {}).get(latest) or {}
            return {"found": True, "url": url, "fetched_at": r.fetched_at, "latest": latest,
                    "dist_tags": d.get("dist-tags"), "version_count": len(d.get("versions") or {}),
                    "modified": to_utc_iso(d.get("modified")), "latest_deprecated": lv.get("deprecated") or False,
                    "latest_has_install_script": lv.get("hasInstallScript", False),
                    "weekly_downloads": _npm_downloads(http, st, pkg.name)}
        if pkg.ecosystem == "pypi":
            url = f"https://pypi.org/pypi/{urllib.parse.quote(pkg.name)}/json"
            r = http.get(st, "pypi.project", url, ttl)
            if not r.found:
                return {"found": False, "url": url}
            info = (r.data or {}).get("info") or {}
            return {"found": True, "url": url, "fetched_at": r.fetched_at, "latest": info.get("version"),
                    "version_count": len((r.data or {}).get("releases") or {}),
                    "license": info.get("license_expression") or info.get("license") or None,
                    "project_urls": info.get("project_urls"), "summary": info.get("summary")}
        if pkg.ecosystem == "cargo":
            url = f"https://crates.io/api/v1/crates/{urllib.parse.quote(pkg.name)}"
            r = http.get(st, "crates.crate", url, ttl)
            if not r.found:
                return {"found": False, "url": url}
            c = (r.data or {}).get("crate") or {}
            return {"found": True, "url": url, "fetched_at": r.fetched_at, "latest": c.get("max_stable_version"),
                    "total_downloads": c.get("downloads"), "recent_downloads": c.get("recent_downloads"),
                    "repository_url": c.get("repository"), "updated_at": to_utc_iso(c.get("updated_at"))}
    except ProviderError as exc:
        result.warnings.append(f"registry lookup unavailable: {exc}")
        return None
    st.not_supported_reason = f"no registry adapter for {pkg.ecosystem}"
    return None


def _npm_downloads(http: Http, st, name: str):
    url = f"https://api.npmjs.org/downloads/point/last-week/{_q(name)}"
    try:
        r = http.get(st, "npm.downloads", url, 24)
    except ProviderError:
        return None
    return (r.data or {}).get("downloads") if r.found else None


def _npm(http: Http, result: Result, pkg: PackageId, ttl: float) -> dict:
    st = result.provider(NAME)
    url = f"https://registry.npmjs.org/{_q(pkg.name)}/{urllib.parse.quote(pkg.version or '')}"
    r = http.get(st, "npm.version", url, ttl)
    if not r.found:
        return _empty(False, url, r.fetched_at)
    d = r.data or {}
    out = _empty(True, url, r.fetched_at)
    dist = d.get("dist") or {}
    scripts = d.get("scripts") or {}
    hooks = {k: scripts[k] for k in INSTALL_HOOKS if k in scripts}
    if d.get("gypfile") and "install" not in hooks:
        hooks["install"] = "(implicit) node-gyp rebuild"
    repo = d.get("repository")
    att = dist.get("attestations") or {}
    out.update({
        "registry": "registry.npmjs.org",
        "license": d.get("license") if isinstance(d.get("license"), str) else None,
        "repository_url": repo.get("url") if isinstance(repo, dict) else (repo if isinstance(repo, str) else None),
        "deprecated": d.get("deprecated") or False,
        "yanked": None,
        "maintainers": [m.get("name") for m in d.get("maintainers") or [] if isinstance(m, dict)],
        "publisher": (d.get("_npmUser") or {}).get("name"),
        "install_scripts": hooks,
        "install_script_risk": bool(hooks),
        "integrity": {"sri": dist.get("integrity"), "sha1": dist.get("shasum"),
                      "registry_signatures": len(dist.get("signatures") or [])} if dist else None,
        "artifacts": [{"url": dist.get("tarball"), "kind": "tarball"}] if dist.get("tarball") else [],
        "attestation_available": bool(att) if dist else None,
        "attestation_url": att.get("url"),
        "attestation_predicate": (att.get("provenance") or {}).get("predicateType"),
        "weekly_downloads": _npm_downloads(http, st, pkg.name),
    })
    return out


def _pypi(http: Http, result: Result, pkg: PackageId, ttl: float, prov_ttl: float) -> dict:
    st = result.provider(NAME)
    url = f"https://pypi.org/pypi/{urllib.parse.quote(pkg.name)}/{urllib.parse.quote(pkg.version or '')}/json"
    r = http.get(st, "pypi.version", url, ttl)
    if not r.found:
        return _empty(False, url, r.fetched_at)
    d = r.data or {}
    info = d.get("info") or {}
    files = d.get("urls") or []
    out = _empty(True, url, r.fetched_at)
    artifacts = [{"filename": f.get("filename"), "kind": f.get("packagetype"),
                  "sha256": (f.get("digests") or {}).get("sha256"),
                  "uploaded_at": to_utc_iso(f.get("upload_time_iso_8601")), "yanked": f.get("yanked")}
                 for f in files]
    wheels = [a for a in artifacts if a["kind"] == "bdist_wheel"]
    sdists = [a for a in artifacts if a["kind"] == "sdist"]
    urls = info.get("project_urls") or {}
    repo_url = next((v for k, v in urls.items() if k.lower() in ("source", "source code", "repository", "code",
                                                                  "github", "homepage")), None)
    att_available = None
    att_url = None
    probe = (wheels or sdists or [None])[0]
    if probe:
        att_url = (f"https://pypi.org/integrity/{urllib.parse.quote(pkg.name)}/"
                   f"{urllib.parse.quote(pkg.version or '')}/{urllib.parse.quote(probe['filename'])}/provenance")
        try:
            pr = http.get(st, "pypi.provenance", att_url, prov_ttl,
                          {"Accept": "application/vnd.pypi.integrity.v1+json"})
            att_available = pr.found
        except ProviderError:
            att_available = None
    out.update({
        "registry": "pypi.org",
        "license": info.get("license_expression") or (info.get("license") or None),
        "license_classifiers": [c for c in info.get("classifiers") or [] if c.startswith("License ::")],
        "repository_url": repo_url or info.get("home_page") or None,
        "published_at": min((a["uploaded_at"] for a in artifacts if a["uploaded_at"]), default=None),
        "deprecated": None,
        "yanked": bool(info.get("yanked")),
        "yanked_reason": info.get("yanked_reason"),
        "maintainers": None,
        # sdist-only releases run setup.py/build backends at install time
        "install_scripts": {"sdist_build_on_install": True} if sdists and not wheels else {},
        "install_script_risk": bool(sdists and not wheels),
        "integrity": {"sha256": [a["sha256"] for a in artifacts]} if artifacts else None,
        "artifacts": artifacts,
        "attestation_available": att_available,
        "attestation_url": att_url if att_available else None,
        "requires_dist": info.get("requires_dist"),
    })
    return out


def _cargo(http: Http, result: Result, pkg: PackageId, ttl: float) -> dict:
    st = result.provider(NAME)
    url = f"https://crates.io/api/v1/crates/{urllib.parse.quote(pkg.name)}/{urllib.parse.quote(pkg.version or '')}"
    r = http.get(st, "crates.version", url, ttl)
    if not r.found:
        return _empty(False, url, r.fetched_at)
    v = (r.data or {}).get("version") or {}
    out = _empty(True, url, r.fetched_at)
    out.update({
        "registry": "crates.io",
        "license": v.get("license"),
        "published_at": to_utc_iso(v.get("created_at")),
        "deprecated": None,
        "yanked": v.get("yanked"),
        "publisher": (v.get("published_by") or {}).get("login"),
        "install_scripts": None,  # build.rs presence is not exposed by the API
        "install_script_risk": None,
        "native_links": v.get("links"),
        "integrity": {"sha256": v.get("checksum")} if v.get("checksum") else None,
        "artifacts": [{"url": f"https://static.crates.io/crates/{pkg.name}/{pkg.name}-{pkg.version}.crate",
                       "kind": "crate", "sha256": v.get("checksum")}],
        "attestation_available": None,
        "total_downloads": v.get("downloads"),
    })
    result.limit("crates.io does not expose build.rs presence; inspect the .crate archive statically before install")
    return out
