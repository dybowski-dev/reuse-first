"""Revalidate a decision record's selected candidate before adoption.

Compares what the record assessed with what the providers report now. Every check ends `same`, `changed` or
`unknown`; adoption may proceed only when nothing is `changed` and every `unknown` is acknowledged.
"""

from __future__ import annotations

import json
import re
import urllib.parse

from lib import audits, decision
from lib.http import Http, ProviderError
from lib.identity import IdentityError, canonical_repo
from lib.model import Result, now_iso
from providers import github

ADVISORY_ID = re.compile(r"\b(?:GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}|CVE-\d{4}-\d{4,}|PYSEC-\d{4}-\d+|"
                         r"RUSTSEC-\d{4}-\d{4}|GO-\d{4}-\d{4,}|MAL-\d{4}-\d+|OSV-\d{4}-\d+)\b", re.IGNORECASE)


def _check(name, expected, observed, status, note=None) -> dict:
    out = {"check": name, "expected": expected, "observed": observed, "status": status}
    if note:
        out["note"] = note
    return out


def _value(res: Result, key: str):
    f = res.facts.get(key)
    return f.get("value") if isinstance(f, dict) else None


def _status(res: Result, provider: str) -> str:
    st = res.providers.get(provider)
    return st.as_dict()["status"] if st else "unavailable"


def recheck(http: Http, policy: dict, rec: dict) -> dict:
    out = {"command": "recheck-decision", "collected_at": now_iso(), "feature_id": rec.get("feature_id"),
           "decision": rec.get("decision"), "checks": [], "audits": {}}
    checks = out["checks"]
    v = decision.validate(rec, now=out["collected_at"], stage="adoption")
    checks.append(_check("record_valid", True, v["valid"], "same" if v["valid"] else "changed",
                         "; ".join(v["errors"][:5]) or None))
    if rec.get("decision") not in decision.EXTERNAL:
        checks.append(_check("external_decision", list(decision.EXTERNAL), rec.get("decision"), "changed",
                             "adopt-and-adapt accepts only external reuse decisions"))
        return _finish(out)

    sc = rec.get("selected_candidate") or {}
    tier = rec.get("risk_tier") or policy["security"]["default_tier"]
    known_ids = {m.upper() for m in ADVISORY_ID.findall(json.dumps(rec))}
    pkg = sc.get("package") or {}
    if pkg.get("ecosystem") and pkg.get("name") and pkg.get("version"):
        _recheck_package(http, policy, out, pkg, sc.get("license"), tier, known_ids)
    if sc.get("repository_url"):
        _recheck_repo(http, policy, out, sc, tier)
    if not pkg.get("version") and not sc.get("repository_url"):
        checks.append(_check("candidate_identity", "package or repository", None, "changed",
                             "record names neither an exact package nor a repository"))
    return _finish(out)


def _recheck_package(http, policy, out, pkg, license_expected, tier, known_ids) -> None:
    checks = out["checks"]
    spec = f"{pkg['ecosystem']}:{pkg['name']}@{pkg['version']}"
    try:
        res = audits.package_audit(http, policy, spec, tier)
    except IdentityError as exc:
        checks.append(_check("package_identity", spec, None, "changed", str(exc)))
        return
    out["audits"]["package"] = {"subject": res.subject, "findings": [f["code"] for f in res.findings]}
    codes = {f["code"] for f in res.findings}
    if codes & {"PACKAGE_NOT_FOUND", "PACKAGE_VERSION_NOT_FOUND"}:
        checks.append(_check("package_version_resolves", spec, None, "changed", "exact version no longer resolves"))
        return
    reg = _value(res, "registry_version") or {}
    resolved = bool(reg) or bool(_value(res, "depsdev_version"))
    checks.append(_check("package_version_resolves", spec, spec if resolved else None,
                         "same" if resolved else "unknown"))
    for flag in ("yanked", "deprecated"):
        if reg.get(flag):
            checks.append(_check(f"package_{flag}", False, True, "changed"))

    expected_digest = pkg.get("integrity")
    observed_digest = reg.get("integrity")
    if not expected_digest:
        checks.append(_check("artifact_integrity", None, observed_digest, "unknown",
                             "record has no digest; record the observed one before adoption"))
    elif observed_digest is None:
        checks.append(_check("artifact_integrity", expected_digest, None, "unknown", "registry gave no digest"))
    else:
        match = str(expected_digest).strip() in json.dumps(observed_digest)
        checks.append(_check("artifact_integrity", expected_digest, observed_digest, "same" if match else "changed"))

    lic = _value(res, "license") or {}
    observed_lic = [x for x in ([lic.get("registry")] + list(lic.get("depsdev") or [])) if x]
    if not license_expected or not observed_lic:
        checks.append(_check("package_license", license_expected, observed_lic or None, "unknown"))
    else:
        exp = audits._norm(license_expected)
        same = any(exp == audits._norm(x) or exp in audits._norm(x) or audits._norm(x) in exp for x in observed_lic)
        checks.append(_check("package_license", license_expected, observed_lic, "same" if same else "changed"))

    vulns = _value(res, "vulnerabilities")
    if vulns is None or _status(res, "osv") not in ("ok", "partial"):
        checks.append(_check("vulnerabilities", "no new advisories", None, "unknown", "OSV unavailable"))
    else:
        new = []
        for item in vulns.get("items") or []:
            ids = {i.upper() for i in (item.get("ids") or []) + (item.get("aliases") or [])}
            if not ids & known_ids:
                new.append({"ids": sorted(ids), "package": item.get("package"), "severity": item.get("severity"),
                            "known_exploited": item.get("known_exploited")})
        checks.append(_check("vulnerabilities", "no advisories beyond those in the record", new or [],
                             "changed" if new else "same",
                             "re-run research for these advisories" if new else None))
    if "KNOWN_EXPLOITED_VULNERABILITY" in codes:
        checks.append(_check("known_exploited", False, True, "changed", "a KEV-listed CVE affects this version"))


def _recheck_repo(http, policy, out, sc, tier) -> None:
    checks = out["checks"]
    try:
        repo = canonical_repo(sc["repository_url"])
    except IdentityError as exc:
        checks.append(_check("repository_identity", sc["repository_url"], None, "changed", str(exc)))
        return
    res = audits.repo_audit(http, policy, repo, tier)
    out["audits"]["repository"] = {"subject": res.subject, "findings": [f["code"] for f in res.findings]}
    facts = res.facts.get("repository") or {}

    def rv(field):
        f = facts.get(field)
        return f.get("value") if isinstance(f, dict) else None

    full = rv("full_name")
    if full is None:
        checks.append(_check("repository_identity", repo, None,
                             "changed" if "REPO_NOT_FOUND" in {f["code"] for f in res.findings} else "unknown"))
        return
    checks.append(_check("repository_identity", repo, full, "same" if full.lower() == repo.lower() else "changed",
                         None if full.lower() == repo.lower() else "renamed or redirected since research"))
    for flag in ("archived", "disabled"):
        if rv(flag):
            checks.append(_check(f"repository_{flag}", False, True, "changed"))
    spdx = rv("license_spdx")
    if sc.get("license") and spdx and spdx != "NOASSERTION" and not (sc.get("package") or {}).get("version"):
        same = audits._norm(spdx) == audits._norm(sc["license"]) or audits._norm(spdx) in audits._norm(sc["license"])
        checks.append(_check("repository_license", sc["license"], spdx, "same" if same else "changed"))

    sha = sc.get("source_commit")
    if sha:
        st = res.provider("github-rest")
        url = f"https://api.github.com/repos/{full}/commits/{urllib.parse.quote(sha)}"
        try:
            r = http.get(st, "commit", url, 24, github.headers())
            got = (r.data or {}).get("sha") if r.found else None
            ok = bool(got) and got.lower() == sha.lower()
            checks.append(_check("source_commit_exists", sha, got, "same" if ok else "changed",
                                 None if ok else "commit not found in the canonical repository"))
        except ProviderError as exc:
            if exc.http_status == 422:  # GitHub: "No commit found for SHA"
                checks.append(_check("source_commit_exists", sha, None, "changed", "no such commit"))
            else:
                checks.append(_check("source_commit_exists", sha, None, "unknown", str(exc)))


def _finish(out: dict) -> dict:
    states = {c["status"] for c in out["checks"]}
    out["changed"] = [c["check"] for c in out["checks"] if c["status"] == "changed"]
    out["unknown"] = [c["check"] for c in out["checks"] if c["status"] == "unknown"]
    out["verdict"] = "STOP_RERUN_RESEARCH" if "changed" in states else (
        "PROCEED_WITH_UNKNOWNS" if "unknown" in states else "PROCEED")
    return out
