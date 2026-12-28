"""Result envelope, facts, findings and provider-status helpers.

Every command emits exactly one JSON document built by ``Result``. Unknown data
is ``None`` (JSON ``null``), never ``False``/``0``/``""``.
"""

from __future__ import annotations

import datetime as _dt
from typing import Any

SCHEMA_VERSION = "1.1.0"
TOOL_VERSION = "2.0.0"  # plugin.json is the source; tests/test_plugin.py fails when they differ

PROVIDER_STATUSES = ("ok", "partial", "unavailable", "not_supported", "error")
SEVERITIES = ("critical", "high", "medium", "low", "info", "unknown")


def now_iso() -> str:
    return _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def to_utc_iso(value: str | None) -> str | None:
    """Normalise an ISO-8601 timestamp to UTC ``...Z``; ``None`` stays ``None``."""
    if not value:
        return None
    try:
        text = value.strip().replace("Z", "+00:00")
        parsed = _dt.datetime.fromisoformat(text)
    except ValueError:
        return value  # keep the provider's value rather than invent one
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=_dt.timezone.utc)
    return parsed.astimezone(_dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def days_between(earlier_iso: str | None, later_iso: str) -> int | None:
    if not earlier_iso:
        return None
    try:
        a = _dt.datetime.fromisoformat(earlier_iso.replace("Z", "+00:00"))
        b = _dt.datetime.fromisoformat(later_iso.replace("Z", "+00:00"))
    except ValueError:
        return None
    return (b - a).days


def fact(value: Any, provider: str, source_url: str | None, observed_at: str, **extra: Any) -> dict:
    """A material fact with its provenance. ``value=None`` means unknown."""
    out = {"value": value, "provider": provider, "source_url": source_url, "observed_at": observed_at}
    out.update({k: v for k, v in extra.items() if v is not None})
    return out


# Which hard gate a finding informs. A hint for the researcher, not a verdict: the gate
# result still depends on version relevance, tier and the intended consumption mode.
GATE_HINTS = {
    "KNOWN_EXPLOITED_VULNERABILITY": "known_vulnerability",
    "KNOWN_VULNERABILITY": "known_vulnerability",
    "TRANSITIVE_VULNERABILITY": "known_vulnerability",
    "EXPLOITATION_STATUS_UNKNOWN": "known_vulnerability",
    "VULNERABILITY_DATA_UNAVAILABLE": "known_vulnerability",
    "DEPENDENCY_GRAPH_UNAVAILABLE": "known_vulnerability",
    "NO_LICENSE_DECLARED": "licensing_policy",
    "LICENSE_UNKNOWN": "licensing_policy",
    "LICENSE_IMPRECISE": "licensing_policy",
    "LICENSE_UNRECOGNIZED": "licensing_policy",
    "LICENSE_METADATA_MISMATCH": "licensing_policy",
    "INTEGRITY_DIGEST_MISSING": "artifact_integrity",
    "PROVENANCE_NOT_CHECKED": "artifact_integrity",
    "SOURCE_MAPPING_UNVERIFIED": "artifact_integrity",
    "PACKAGE_NOT_FOUND": "artifact_integrity",
    "PACKAGE_VERSION_NOT_FOUND": "artifact_integrity",
    "REPO_NOT_FOUND": "artifact_integrity",
    "REPO_RENAMED_OR_REDIRECTED": "artifact_integrity",
    "REPO_IS_FORK": "artifact_integrity",
    "INSTALL_SCRIPTS_PRESENT": "malicious_behavior",
    "PACKAGE_YANKED": "malicious_behavior",
    "REPO_ARCHIVED": "maintenance_viability",
    "REPO_DISABLED": "maintenance_viability",
    "STALE_ACTIVITY": "maintenance_viability",
    "PACKAGE_DEPRECATED": "maintenance_viability",
    "NO_RELEASES_OR_TAGS": "maintenance_viability",
    "BOT_DOMINATED_ACTIVITY": "maintenance_viability",
    "SINGLE_MAINTAINER_CONCENTRATION": "maintenance_viability",
    "NEW_PROJECT": "maintenance_viability",
    "DEVELOPING_PROJECT": "maintenance_viability",
}


def finding(
    code: str,
    severity: str,
    subject: str,
    evidence: dict,
    interpretation: str,
    status: str | None = None,
    required_action: str | None = None,
) -> dict:
    if severity not in SEVERITIES:
        raise ValueError(f"bad severity {severity}")
    out = {
        "code": code,
        "severity": severity,
        "subject": subject,
        "evidence": evidence,
        "interpretation": interpretation,
    }
    if code in GATE_HINTS:
        hint = GATE_HINTS[code]
        if code in ("KNOWN_VULNERABILITY", "TRANSITIVE_VULNERABILITY") and severity == "high":
            hint = "high_severity_vulnerability"
        out["gate_hint"] = hint
    if status:
        out["status"] = status
    if required_action:
        out["required_action"] = required_action
    return out


class ProviderStatus:
    """Mutable per-provider status collected while a command runs."""

    def __init__(self, name: str):
        self.name = name
        self.calls: list[dict] = []
        self.errors: list[str] = []
        self.not_supported_reason: str | None = None

    def record(self, endpoint: str, ok: bool, from_cache: bool = False, stale: bool = False,
               http_status: int | None = None, error: str | None = None, fetched_at: str | None = None) -> None:
        self.calls.append({
            "endpoint": endpoint,
            "ok": ok,
            "from_cache": from_cache,
            "stale": stale,
            "http_status": http_status,
            "fetched_at": fetched_at,
        })
        if error:
            self.errors.append(f"{endpoint}: {error}")

    def as_dict(self) -> dict:
        if self.not_supported_reason:
            status = "not_supported"
        elif not self.calls:
            status = "unavailable"  # nothing collected is never an "ok" or a silent skip
        else:
            oks = [c for c in self.calls if c["ok"]]
            if len(oks) == len(self.calls):
                status = "ok"
            elif oks:
                status = "partial"
            else:
                status = "unavailable"
        return {
            "status": status,
            "calls": self.calls,
            "errors": self.errors,
            "stale": any(c["stale"] for c in self.calls),
            "from_cache": bool(self.calls) and all(c["from_cache"] for c in self.calls if c["ok"]),
            **({"reason": self.not_supported_reason} if self.not_supported_reason else {}),
        }


class Result:
    def __init__(self, command: str, subject: dict):
        self.command = command
        self.collected_at = now_iso()
        self.subject = subject
        self.facts: dict[str, Any] = {}
        self.findings: list[dict] = []
        self.providers: dict[str, ProviderStatus] = {}
        self.missing_fields: list[str] = []
        self.stale_fields: list[str] = []
        self.coverage_limitations: list[str] = []
        self.warnings: list[str] = []

    def provider(self, name: str) -> ProviderStatus:
        if name not in self.providers:
            self.providers[name] = ProviderStatus(name)
        return self.providers[name]

    def missing(self, field: str) -> None:
        if field not in self.missing_fields:
            self.missing_fields.append(field)

    def limit(self, text: str) -> None:
        if text not in self.coverage_limitations:
            self.coverage_limitations.append(text)

    def stale(self, field: str) -> None:
        if field not in self.stale_fields:
            self.stale_fields.append(field)

    def add(self, f: dict) -> None:
        self.findings.append(f)

    def as_dict(self) -> dict:
        return {
            "schema_version": SCHEMA_VERSION,
            "tool_version": TOOL_VERSION,
            "command": self.command,
            "collected_at": self.collected_at,
            "subject": self.subject,
            "facts": self.facts,
            "findings": self.findings,
            "providers": {k: v.as_dict() for k, v in self.providers.items()},
            "data_quality": {
                "missing_fields": self.missing_fields,
                "stale_fields": self.stale_fields,
                "coverage_limitations": self.coverage_limitations,
            },
            "warnings": self.warnings,
        }
