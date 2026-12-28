"""CISA Known Exploited Vulnerabilities catalog: downloaded once, cached as a versioned snapshot."""

from __future__ import annotations

from lib.http import Http, ProviderError
from lib.model import Result, days_between, to_utc_iso

URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NAME = "cisa-kev"


class Catalog:
    def __init__(self, version: str | None, released: str | None, fetched_at: str, entries: dict[str, dict],
                 stale: bool):
        self.version = version
        self.released = released
        self.fetched_at = fetched_at
        self.entries = entries
        self.stale = stale

    def describe(self) -> dict:
        return {"catalog_version": self.version, "date_released": self.released, "snapshot_fetched_at":
                self.fetched_at, "entries": len(self.entries), "stale": self.stale, "source_url": URL}


def load(http: Http, result: Result, policy: dict) -> Catalog | None:
    """Return the catalog, or None when active-exploitation status must be treated as UNKNOWN."""
    st = result.provider(NAME)
    try:
        r = http.get(st, "catalog", URL, policy["cache"]["kev_catalog_ttl_hours"])
    except ProviderError as exc:
        result.warnings.append(f"CISA KEV catalog unavailable: {exc}")
        return None
    data = r.data or {}
    vulns = data.get("vulnerabilities")
    if not isinstance(vulns, list):
        st.record("catalog.shape", False, error="no vulnerabilities array")
        return None
    entries = {}
    for v in vulns:
        cve = (v.get("cveID") or "").upper()
        if cve:
            entries[cve] = {
                "cve": cve, "vendor": v.get("vendorProject"), "product": v.get("product"),
                "date_added": v.get("dateAdded"), "due_date": v.get("dueDate"),
                "known_ransomware_use": v.get("knownRansomwareCampaignUse"),
                "required_action": v.get("requiredAction"),
            }
    age_h = None
    d = days_between(r.fetched_at, result.collected_at)
    if d is not None:
        age_h = d * 24
    too_old = r.stale and age_h is not None and age_h > policy["cache"]["kev_max_staleness_hours"]
    cat = Catalog(data.get("catalogVersion"), to_utc_iso(data.get("dateReleased")), r.fetched_at, entries, r.stale)
    if too_old:
        result.stale("cisa_kev.catalog")
        result.warnings.append("CISA KEV snapshot is older than kev_max_staleness_hours: exploitation status UNKNOWN")
        return None
    if r.stale:
        result.stale("cisa_kev.catalog")
    return cat
