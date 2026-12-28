"""OpenSSF Scorecard public API provider. Keeps per-check results; the aggregate is informational."""

from __future__ import annotations

from lib.http import Http, ProviderError
from lib.model import Result, days_between, fact, finding, to_utc_iso

API = "https://api.securityscorecards.dev/projects/github.com"
NAME = "openssf-scorecard"

# Risk levels as documented in ossf/scorecard docs/checks.md (verify when the check set changes).
CHECK_RISK = {
    "Dangerous-Workflow": "critical", "Webhooks": "critical",
    "Binary-Artifacts": "high", "Branch-Protection": "high", "Code-Review": "high",
    "Dependency-Update-Tool": "high", "Maintained": "high", "Signed-Releases": "high",
    "Token-Permissions": "high", "Vulnerabilities": "high",
    "Fuzzing": "medium", "Packaging": "medium", "Pinned-Dependencies": "medium", "SAST": "medium",
    "Security-Policy": "medium",
    "CI-Tests": "low", "CII-Best-Practices": "low", "Contributors": "low", "License": "low",
}
# Checks that matter most for each usage tier (spec 11.5).
TIER_PRIORITY = {
    "T0": set(),
    "T1": {"Maintained", "Vulnerabilities", "Dangerous-Workflow", "Code-Review", "License"},
    "T2": {"Maintained", "Vulnerabilities", "Dangerous-Workflow", "Code-Review", "Branch-Protection",
           "Token-Permissions", "Pinned-Dependencies", "Security-Policy", "Packaging", "SAST", "Binary-Artifacts"},
}
TIER_PRIORITY["T3"] = set(CHECK_RISK)
SEVERITY_FOR_RISK = {"critical": "high", "high": "medium", "medium": "low", "low": "info"}


def collect(http: Http, result: Result, repo: str, policy: dict, tier: str = "T1") -> None:
    st = result.provider(NAME)
    url = f"{API}/{repo}"
    subj = f"github:{repo}"
    sec = policy["security"]
    try:
        r = http.get(st, "projects.get", url, policy["cache"]["scorecard_ttl_hours"])
    except ProviderError as exc:
        result.warnings.append(f"scorecard unavailable: {exc}")
        result.missing("scorecard")
        result.add(finding("SCORECARD_UNAVAILABLE", "medium" if tier in ("T2", "T3") else "low", subj,
                           {"error": str(exc)}, "Scorecard evidence could not be retrieved: security signals are "
                           "UNKNOWN. Increase manual review for T2/T3.", status="unknown"))
        return
    if not r.found:
        result.facts["scorecard"] = fact(None, NAME, url, r.fetched_at, note="no public Scorecard report")
        result.missing("scorecard")
        result.add(finding("SCORECARD_NOT_PUBLISHED", "medium" if tier in ("T2", "T3") else "low", subj,
                           {"url": url}, "No public Scorecard report exists. Signals are UNKNOWN, not negative; "
                           "optionally run a pinned Scorecard CLI in a controlled environment.", status="unknown"))
        return
    if r.stale:
        result.stale("scorecard")
    d = r.data or {}
    scan_date = to_utc_iso(d.get("date"))
    checks = []
    priority = TIER_PRIORITY.get(tier, TIER_PRIORITY["T1"])
    low = sec["scorecard_low_check_threshold"]
    for c in d.get("checks") or []:
        name = c.get("name")
        score = c.get("score")
        risk = CHECK_RISK.get(name, "unmapped")
        inconclusive = score is None or score < 0
        checks.append({
            "name": name,
            "score": None if inconclusive else score,
            "status": "inconclusive" if inconclusive else "scored",
            "risk": risk,
            "reason": c.get("reason"),
            "details": (c.get("details") or [])[:5],
            "doc": (c.get("documentation") or {}).get("url"),
            "tier_priority": name in priority,
        })
        if name not in priority:
            continue
        if inconclusive:
            result.add(finding("SCORECARD_CHECK_INCONCLUSIVE", "low", subj, {"check": name, "reason": c.get("reason")},
                               "Check could not be evaluated: UNKNOWN, not passed.", status="unknown"))
        elif score <= low and risk in ("critical", "high", "medium"):
            result.add(finding("SCORECARD_CHECK_LOW", SEVERITY_FOR_RISK[risk], subj,
                               {"check": name, "score": score, "risk": risk, "reason": c.get("reason")},
                               "Low score on a check relevant to this tier: inspect the underlying practice. A low "
                               "score is a signal, not proof of malice."))
    result.facts["scorecard"] = fact({
        "aggregate_score": d.get("score"),
        "aggregate_note": "informational only; do not use as a trust score",
        "scan_date": scan_date,
        "scanned_commit": (d.get("repo") or {}).get("commit"),
        "scorecard_version": (d.get("scorecard") or {}).get("version"),
        "checks": checks,
        "report_url": f"https://scorecard.dev/viewer/?uri=github.com/{repo}",
    }, NAME, url, r.fetched_at)
    age = days_between(scan_date, result.collected_at)
    if age is not None and age > sec["scorecard_stale_days"]:
        result.stale("scorecard.scan_date")
        result.add(finding("SCORECARD_STALE", "low", subj, {"scan_date": scan_date, "age_days": age},
                           "Scorecard report is older than policy allows; results may not reflect the current repo."))
