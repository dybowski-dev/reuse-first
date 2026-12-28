"""Command implementations. Scripts collect and flag evidence; they never pick a strategy."""

from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor

from providers import cisa_kev, depsdev, github, osv, registry, scorecard, search

from .http import Http
from .identity import PackageId, canonical_repo, parse_package
from .model import Result, fact, finding

TIERS = ("T0", "T1", "T2", "T3")
ADVISORY_WORKERS = 8


def repo_audit(http: Http, policy: dict, repo_text: str, tier: str = "T1") -> Result:
    repo = canonical_repo(repo_text)
    res = Result("repo-audit", {"type": "repository", "id": f"github:{repo}", "requested": repo_text,
                                "usage_tier": tier})
    raw = github.collect(http, res, repo, policy)
    canonical = (raw or {}).get("full_name") or repo
    res.subject["canonical"] = f"github:{canonical}"
    if raw is not None:
        scorecard.collect(http, res, canonical, policy, tier)
    res.limit("GitHub metadata describes the source project only; it does not establish the integrity of any "
              "package artifact (audit the exact artifact with package-audit)")
    return res


def package_lookup(http: Http, policy: dict, spec: str) -> Result:
    pkg = parse_package(spec, require_version=False)
    res = Result("package-lookup", {"type": "package", "id": pkg.display, "ecosystem": pkg.ecosystem,
                                    "name": pkg.name, "purl": pkg.purl})
    ttl = policy["cache"]["package_metadata_ttl_hours"]
    dd = depsdev.package(http, res, pkg, ttl)
    reg = registry.lookup(http, res, pkg, policy)
    if dd is not None:
        res.facts["depsdev_package"] = fact(dd if dd.get("found") else None, depsdev.NAME, dd["url"],
                                            dd.get("fetched_at") or res.collected_at)
    if reg is not None:
        res.facts["registry_package"] = fact(reg if reg.get("found") else None, registry.NAME, reg.get("url"),
                                             reg.get("fetched_at") or res.collected_at)
    found = [x.get("found") for x in (dd, reg) if x is not None]
    if found and not any(found):
        res.add(finding("PACKAGE_NOT_FOUND", "high", pkg.display, {"depsdev": dd and dd.get("url"),
                                                                    "registry": reg and reg.get("url")},
                        "Package not found in any queried source. Check the exact name: look-alike names are a "
                        "supply-chain risk."))
    elif not found:
        res.warnings.append("no provider returned package metadata")
    res.limit("package-lookup is metadata only: no vulnerability, integrity or provenance checks. Audit the "
              "selected exact version with package-audit before adoption.")
    return res


def check(http: Http, policy: dict, spec: str, tier: str = "T1") -> Result:
    """One call for any candidate: OWNER/REPO or a GitHub URL, a package version, or a package name.

    A name without a version means "the latest": look it up, then audit that exact version.
    """
    if _looks_like_repo(spec):
        return repo_audit(http, policy, spec, tier)
    pkg = parse_package(spec, require_version=False)
    look = package_lookup(http, policy, PackageId(pkg.ecosystem, pkg.name, None).display)
    if any(f["code"] == "PACKAGE_NOT_FOUND" for f in look.findings):
        near = search.suggest(http, look, pkg)
        look.facts["similar_names"] = fact(near, "search", None, look.collected_at)
        return look
    reg = (look.facts.get("registry_package") or {}).get("value") or {}
    dd = (look.facts.get("depsdev_package") or {}).get("value") or {}
    latest = reg.get("latest") or dd.get("default_version")
    if not (pkg.version or latest):
        return look  # nothing to audit; the lookup already says which source failed
    res = package_audit(http, policy, PackageId(pkg.ecosystem, pkg.name, pkg.version or latest).display, tier)
    if latest:
        res.facts["latest_version"] = fact(latest, look.command, None, look.collected_at)
    return res


def _looks_like_repo(spec: str) -> bool:
    if "github.com" in spec:
        return True
    return "/" in spec and ":" not in spec.split("/")[0]


def _license_tokens(expr) -> set[str]:
    if not expr:
        return set()
    if isinstance(expr, list):
        expr = " OR ".join(x for x in expr if x)
    return {t.upper() for t in re.split(r"[\s()]+|\bAND\b|\bOR\b|\bWITH\b", str(expr), flags=re.I)
            if t and t.upper() not in ("AND", "OR", "WITH")}


def package_audit(http: Http, policy: dict, spec: str, tier: str = "T1", include_transitive: bool | None = None) -> Result:
    pkg = parse_package(spec, require_version=True)
    sec = policy["security"]
    ttl = policy["cache"]
    if include_transitive is None:
        include_transitive = bool(sec.get("transitive_vulnerability_scan", True))
    res = Result("package-audit", {"type": "package_version", "id": pkg.display, "ecosystem": pkg.ecosystem,
                                   "name": pkg.name, "version": pkg.version, "purl": pkg.purl, "usage_tier": tier})

    def depsdev_facts():
        v = depsdev.version(http, res, pkg, ttl["package_metadata_ttl_hours"])
        graph = depsdev.dependencies(http, res, pkg, ttl["package_metadata_ttl_hours"]) if v and v.get("found") else None
        return v, graph

    res.provider(depsdev.NAME)  # keeps the order of sources in the output stable
    with ThreadPoolExecutor(max_workers=2) as pool:
        first, second = pool.submit(depsdev_facts), pool.submit(registry.version, http, res, pkg, policy)
        (dv, deps), reg = first.result(), second.result()
    found = [x.get("found") for x in (dv, reg) if x is not None]
    if found and not any(found):
        res.add(finding("PACKAGE_VERSION_NOT_FOUND", "high", pkg.display, {},
                        "This exact package version was not found. Verify name and version: do not adopt."))
        return res

    # --- artifact metadata ---------------------------------------------------
    at = res.collected_at
    if dv and dv.get("found"):
        res.facts["depsdev_version"] = fact({k: v for k, v in dv.items() if k not in ("found", "url", "fetched_at")},
                                            depsdev.NAME, dv["url"], dv["fetched_at"])
    if reg and reg.get("found"):
        res.facts["registry_version"] = fact({k: v for k, v in reg.items() if k not in ("found", "url", "fetched_at")},
                                             registry.NAME, reg["url"], reg["fetched_at"])

    _license_findings(res, pkg, dv, reg)
    _source_mapping(res, pkg, dv, reg)
    _artifact_findings(res, pkg, dv, reg, tier)

    # --- dependency graph -----------------------------------------------------
    res.facts["dependencies"] = depsdev.summarize_dependencies(deps, dv["url"] if dv else "", at)
    if deps is None and tier in ("T2", "T3"):
        res.add(finding("DEPENDENCY_GRAPH_UNAVAILABLE", "medium", pkg.display, {},
                        "Transitive dependencies could not be resolved: their vulnerability state is UNKNOWN.",
                        status="unknown", required_action="Resolve the graph from a lockfile after approval, then "
                        "re-run vulnerability checks."))

    # --- vulnerabilities ------------------------------------------------------
    targets = [pkg]
    if include_transitive and deps:
        seen = {pkg.display}
        for n in deps["direct"] + deps["indirect"]:
            if n["name"] and n["version"]:
                p = PackageId(pkg.ecosystem, n["name"], n["version"])
                if p.display not in seen:
                    seen.add(p.display)
                    targets.append(p)
    _vulnerabilities(http, res, policy, pkg, targets, deps)
    return res


def _norm(text: str) -> str:
    return re.sub(r"[^A-Z0-9]", "", str(text).upper()).replace("LICENSE", "").replace("VERSION", "")


def _license_findings(res: Result, pkg: PackageId, dv, reg) -> None:
    dd_lic = (dv or {}).get("licenses") if dv and dv.get("found") else None
    reg_lic = (reg or {}).get("license") if reg and reg.get("found") else None
    known = [x for x in (dd_lic or []) if x and x.lower() not in ("non-standard", "unknown")]
    res.facts["license"] = fact({"depsdev": dd_lic, "registry": reg_lic,
                                 "classifiers": (reg or {}).get("license_classifiers")}, "derived", None,
                                res.collected_at, note="metadata only; read the license text in the artifact")
    classifiers_only = [c for c in (reg or {}).get("license_classifiers") or [] if "License ::" in c]
    if not known and not reg_lic and classifiers_only:
        res.add(finding("LICENSE_IMPRECISE", "medium", pkg.display,
                        {"depsdev": dd_lic, "classifiers": classifiers_only},
                        "Only a trove classifier names the licence family; the exact licence is not known.", status="unknown",
                        required_action="Read the LICENSE file shipped in the artifact and record its SPDX id."))
        return
    if not known and not reg_lic:
        res.add(finding("LICENSE_UNKNOWN", "high", pkg.display, {"depsdev": dd_lic, "registry": reg_lic},
                        "No recognised license metadata for this release: treat as UNKNOWN, not permissive.",
                        status="unknown", required_action="Hold for policy/legal review; no copying or vendoring."))
        return
    a = {_norm(t) for t in _license_tokens(known)}
    b = _norm(reg_lic) if isinstance(reg_lic, str) else ""
    classifiers = " ".join((reg or {}).get("license_classifiers") or [])
    if a and b and not any(t and (t in b or b in t) for t in a) and not any(t in _norm(classifiers) for t in a):
        res.add(finding("LICENSE_METADATA_MISMATCH", "medium", pkg.display, {"depsdev": dd_lic, "registry": reg_lic},
                        "Providers disagree on the license. Reconcile against the license text in the artifact."))


def _source_mapping(res: Result, pkg: PackageId, dv, reg) -> None:
    mapping = {"claimed_repository": (reg or {}).get("repository_url"), "depsdev_source_repo": None,
               "relation_provenance": None, "verified": None}
    for rp in (dv or {}).get("related_projects") or []:
        if rp.get("relation_type") == "SOURCE_REPO":
            mapping["depsdev_source_repo"] = rp.get("project")
            mapping["relation_provenance"] = rp.get("relation_provenance")
            break
    prov = [p for p in ((dv or {}).get("slsa_provenances") or []) + ((dv or {}).get("attestations") or [])
            if p.get("source_repository")]
    if prov and any(p.get("verified_by_depsdev") for p in prov):
        mapping["verified"] = True
        mapping["basis"] = "attestation verified by deps.dev (not re-verified locally)"
    elif mapping["relation_provenance"] and mapping["relation_provenance"] != "UNVERIFIED_METADATA":
        mapping["verified"] = True
        mapping["basis"] = f"deps.dev relation provenance {mapping['relation_provenance']}"
    else:
        mapping["verified"] = False if (mapping["claimed_repository"] or mapping["depsdev_source_repo"]) else None
    res.facts["source_mapping"] = fact(mapping, "derived", None, res.collected_at)
    if not mapping["verified"]:
        res.add(finding("SOURCE_MAPPING_UNVERIFIED", "low", pkg.display, mapping,
                        "Package-to-repository mapping is a metadata claim only. Do not transfer repository "
                        "reputation to this artifact.", status="unverified"))


def _artifact_findings(res: Result, pkg: PackageId, dv, reg, tier: str) -> None:
    if reg and reg.get("found"):
        if reg.get("install_script_risk"):
            res.add(finding("INSTALL_SCRIPTS_PRESENT", "high" if tier in ("T2", "T3") else "medium", pkg.display,
                            {"scripts": reg.get("install_scripts")},
                            "Installing runs code from this package. Read every hook statically before any install; "
                            "never run it during research.", required_action="Inspect hook sources; install only in "
                            "the implementation phase under the sandbox policy."))
        if reg.get("deprecated"):
            res.add(finding("PACKAGE_DEPRECATED", "medium", pkg.display, {"message": reg.get("deprecated")},
                            "The registry marks this release deprecated."))
        if reg.get("yanked"):
            res.add(finding("PACKAGE_YANKED", "high", pkg.display, {"reason": reg.get("yanked_reason")},
                            "This release was yanked by its publisher. Do not adopt."))
        if not reg.get("integrity"):
            res.add(finding("INTEGRITY_DIGEST_MISSING", "medium", pkg.display, {},
                            "No artifact digest published by the registry: integrity UNKNOWN.", status="unknown"))
    elif dv and dv.get("is_deprecated"):
        res.add(finding("PACKAGE_DEPRECATED", "medium", pkg.display, {"source": "deps.dev"},
                        "deps.dev marks this version deprecated."))
    att = (reg or {}).get("attestation_available")
    dd_prov = ((dv or {}).get("slsa_provenances") or []) + ((dv or {}).get("attestations") or [])
    status = {
        "status": "provenance_not_checked",
        "registry_attestation_available": att,
        "depsdev_provenance_records": len(dd_prov),
        "depsdev_reports_verified": any(p.get("verified_by_depsdev") for p in dd_prov) if dd_prov else None,
        "note": "this CLI does not verify signatures; presence is not a pass",
        "manual_verification": {
            "npm": "npm audit signatures (after install, in the implementation sandbox)",
            "pypi": "pypi-attestations verify pypi --repository <expected repo> <file>",
            "github": "gh attestation verify <artifact> --repo <owner/repo>",
        }.get(pkg.ecosystem, "use the ecosystem's sigstore/SLSA verifier"),
    }
    res.facts["provenance"] = fact(status, "derived", (reg or {}).get("attestation_url"), res.collected_at)
    sev = {"T0": "info", "T1": "low", "T2": "medium", "T3": "high"}[tier]
    res.add(finding("PROVENANCE_NOT_CHECKED", sev, pkg.display, status,
                    "Artifact provenance was not cryptographically verified by this tool. T2/T3 need a manual "
                    "verification step or a documented exception." + (
                        " No attestation appears to exist." if att is False and not dd_prov else ""),
                    status="not_checked"))


def _alias_groups(ids: list[str], detail: dict) -> list[list[str]]:
    """Merge advisories for one package that alias each other (GHSA/PYSEC/CVE for the same issue)."""
    groups: list[set[str]] = []
    for vid in ids:
        names = {vid, *((detail.get(vid) or {}).get("aliases") or [])}
        merged = [g for g in groups if g & names]
        new = set(names)
        for g in merged:
            new |= g
            groups.remove(g)
        groups.append(new)
    return [sorted(i for i in g if i in ids) for g in groups]


def _advisory_details(http: Http, res: Result, ids: list[str], ttl: float) -> dict[str, dict | None]:
    """Fetch advisories in parallel. Each worker writes to its own Result, merged in id order, so the report does not
    depend on which request finished first."""
    def one(vid: str):
        part = Result("advisory", {})
        return osv.details(http, part, vid, ttl), part

    out: dict[str, dict | None] = {}
    if not ids:
        return out
    with ThreadPoolExecutor(max_workers=min(ADVISORY_WORKERS, len(ids))) as pool:
        for vid, (d, part) in zip(ids, pool.map(one, ids)):
            out[vid] = d
            for name, st in part.providers.items():
                res.provider(name).calls.extend(st.calls)
                res.provider(name).errors.extend(st.errors)
    return out


def _vulnerabilities(http: Http, res: Result, policy: dict, root: PackageId, targets: list[PackageId],
                     deps) -> None:
    sec = policy["security"]
    ttl = policy["cache"]["vulnerability_ttl_hours"]
    hits = osv.query_batch(http, res, targets, ttl)
    if hits is None:
        res.facts["vulnerabilities"] = fact(None, osv.NAME, f"{osv.API}/querybatch", res.collected_at,
                                            note="OSV query failed: vulnerability state UNKNOWN")
        res.add(finding("VULNERABILITY_DATA_UNAVAILABLE", "high", root.display, {},
                        "OSV could not be queried. Absence of results is NOT absence of vulnerabilities.",
                        status="unknown", required_action="Retry; block T2/T3 adoption until checked."))
        return
    ids = sorted({i for v in hits.values() for i in v})
    limit = int(sec.get("osv_detail_fetch_limit", 60))
    if len(ids) > limit:
        res.limit(f"{len(ids)} advisories matched; details fetched for the first {limit} (direct package first)")
    order = hits[root.display] + [i for i in ids if i not in hits[root.display]]
    detail = _advisory_details(http, res, order[:limit], ttl)

    cves = sorted({a for d in detail.values() if d for a in [d["id"], *d["aliases"]] if a.upper().startswith("CVE-")})
    kev = cisa_kev.load(http, res, policy) if cves else None
    kev_known = (kev is not None) if cves else True
    res.facts["kev_catalog"] = fact(kev.describe() if kev else None, cisa_kev.NAME, cisa_kev.URL, res.collected_at,
                                    note=None if cves else "no CVE aliases to correlate; catalog not needed")

    rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0, "unknown": -1}
    summary = []
    for target in targets:
        for group in _alias_groups(hits.get(target.display, []), detail):
            direct = target.display == root.display
            known = [detail[i] for i in group if detail.get(i)]
            known = [d for d in known if not d["withdrawn"]]
            if not known:
                if all(detail.get(i) and detail[i]["withdrawn"] for i in group):
                    continue
                summary.append({"ids": group, "package": target.display, "direct": direct, "severity": "unknown",
                                "details": "not fetched"})
                res.add(finding("KNOWN_VULNERABILITY" if direct else "TRANSITIVE_VULNERABILITY", "medium",
                                target.display, {"ids": group}, "OSV matched this version; details were not "
                                "fetched (limit or error), severity UNKNOWN.", status="applicable_version_match"))
                continue
            sevs = [osv.severity_of(d["_raw"]) for d in known]
            sev, sev_basis = max(sevs, key=lambda x: rank[x[0]])
            fixed = sorted({v for d in known for v in osv.fixed_versions(d["_raw"], target)})
            aliases = sorted({a for d in known for a in d["aliases"]} - set(group))
            all_ids = [*group, *aliases]
            kev_hits = [kev.entries[c.upper()] for c in all_ids if kev and c.upper() in kev.entries]
            primary = known[0]
            entry = {"ids": group, "aliases": aliases, "package": target.display, "direct": direct,
                     "severity": sev, "severity_basis": sev_basis, "summary": primary["summary"],
                     "fixed_versions": fixed, "modified": max(d["modified"] or "" for d in known) or None,
                     "source_urls": [d["source_url"] for d in known],
                     "known_exploited": True if kev_hits else (None if not kev_known else False)}
            summary.append(entry)
            ev = {"ids": group, "aliases": aliases, "summary": primary["summary"], "fixed_versions": fixed,
                  "sources": entry["source_urls"], "severity_basis": sev_basis}
            if kev_hits:
                res.add(finding("KNOWN_EXPLOITED_VULNERABILITY", "critical", target.display,
                                {**ev, "kev": kev_hits},
                                "CISA KEV lists this CVE as actively exploited. KEV membership does not by itself "
                                "prove this exact version/code path is affected; OSV matched the version.",
                                status="applicable_version_match",
                                required_action="Block per active-exploitation policy unless a fixed version is "
                                "selected or the code path is proven unreachable (non-waivable if relevant)."))
            code = "KNOWN_VULNERABILITY" if direct else "TRANSITIVE_VULNERABILITY"
            fsev = sev if sev != "unknown" else "medium"
            res.add(finding(code, fsev, target.display, ev,
                            "OSV reports this exact version as affected. Relevance to the used code path is "
                            "UNKNOWN until reviewed." + (" Severity could not be determined." if sev == "unknown" else ""),
                            status="applicable_version_match",
                            required_action=("Select a fixed version: " + ", ".join(fixed)) if fixed
                            else "No fixed version listed: mitigate, pick an alternative, or record risk acceptance."))
    res.facts["vulnerabilities"] = fact({
        "queried_packages": len(targets),
        "transitive_included": len(targets) > 1,
        "advisory_count": len(summary),
        "note_grouping": "advisories that alias each other are merged into one item",
        "direct_count": sum(1 for s in summary if s["direct"]),
        "items": summary,
        "kev_status": "checked" if (cves and kev) else ("unknown" if cves else "not_needed"),
    }, osv.NAME, f"{osv.API}/querybatch", res.collected_at,
        note="a clean result is not proof the artifact is vulnerability-free")
    if cves and kev is None:
        res.add(finding("EXPLOITATION_STATUS_UNKNOWN", "medium", root.display, {"cves": cves[:20]},
                        "CISA KEV catalog unavailable or too stale: active-exploitation status UNKNOWN.",
                        status="unknown"))
    if deps is None and len(targets) == 1:
        res.limit("vulnerability scan covered the package itself only (no resolved dependency graph)")
