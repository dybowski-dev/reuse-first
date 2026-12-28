"""Trust-model fixtures replayed from real recorded responses, then mutated per scenario."""

import copy
import json
from datetime import timezone, datetime, timedelta
from pathlib import Path

import pytest
from lib import audits
from lib.cache import Cache
from lib.http import Http

REC = json.loads((Path(__file__).parent / "fixtures" / "recorded.json").read_text())


def iso(days_ago: float) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")


class Replay:
    """Serves recorded responses. `override(url_contains, fn)` rewrites a response: fn(data) -> data | (status, data)."""

    def __init__(self):
        self.rec = copy.deepcopy(REC)
        self.overrides: list[tuple[str, object]] = []
        self.calls: list[str] = []

    def override(self, needle, fn):
        self.overrides.insert(0, (needle, fn))
        return self

    def __call__(self, method, url, headers, body, timeout):
        self.calls.append(url)
        sent = json.loads(body) if body else None
        hits = sorted((o for o in self.overrides if o[0] in url), key=lambda o: -len(o[0]))
        for _needle, fn in hits[:1]:  # most specific override wins
            base = next((r for r in self.rec if r["url"] == url and r["body"] == sent), None)
            data = json.loads(base["data"]) if base and base["status"] == 200 else None
            out = fn(data, sent) if fn.__code__.co_argcount == 2 else fn(data)
            status, data = out if isinstance(out, tuple) else (200, out)
            return status, {}, (b"" if data is None else json.dumps(data).encode())
        for r in self.rec:
            if r["method"] == method and r["url"] == url and r["body"] == sent:
                return r["status"], {k.lower(): v for k, v in r["headers"].items()}, r["data"].encode()
        raise AssertionError(f"unrecorded request {method} {url}")


@pytest.fixture
def replay():
    return Replay()


@pytest.fixture
def run(tmp_path, replay, policy):
    def _run(kind, subject, tier="T2", mode="normal"):
        http = Http(Cache(tmp_path / "c"), mode=mode, transport=replay, sleep=lambda s: None, retries=0)
        if kind == "repo":
            return audits.repo_audit(http, policy, subject, tier).as_dict()
        return audits.package_audit(http, policy, subject, tier).as_dict()
    return _run


def codes(doc):
    return [f["code"] for f in doc["findings"]]


def sev(doc, code):
    return [f["severity"] for f in doc["findings"] if f["code"] == code]


def assert_envelope(doc):
    for k in ("schema_version", "tool_version", "collected_at", "subject", "facts", "findings", "providers",
              "data_quality", "warnings"):
        assert k in doc
    assert set(doc["data_quality"]) >= {"missing_fields", "stale_fields", "coverage_limitations"}
    for p in doc["providers"].values():
        assert p["status"] in ("ok", "partial", "unavailable", "not_supported", "error")


REPO = "api.github.com/repos/psf/requests"


def test_repo_baseline_is_clean_and_complete(run):
    doc = run("repo", "psf/requests")
    assert_envelope(doc)
    assert doc["subject"]["id"] == "github:psf/requests"
    assert doc["providers"]["github-rest"]["status"] == "ok"
    for bad in ("REPO_ARCHIVED", "NO_LICENSE_DECLARED", "STALE_ACTIVITY", "NEW_PROJECT", "REPO_NOT_FOUND"):
        assert bad not in codes(doc)
    f = doc["facts"]
    assert f["repository"]["license_spdx"]["value"] == "Apache-2.0"
    assert f["repository"]["license_spdx"]["provider"] == "github-rest" and f["repository"]["license_spdx"]["source_url"]
    assert f["scorecard"]["value"]["aggregate_score"] is not None


def test_high_star_abandoned_project_is_not_trusted_for_popularity(run, replay):
    def abandon(d):
        d.update(archived=True, pushed_at=iso(1500), updated_at=iso(1500))
        return d

    def old_commits(d):
        for i, c in enumerate(d):
            c["commit"]["committer"]["date"] = c["commit"]["author"]["date"] = iso(1500 + i)
        return d
    replay.override(REPO + "/commits", old_commits)
    replay.override(REPO, lambda d: abandon(d) if isinstance(d, dict) and "full_name" in d else d)
    doc = run("repo", "psf/requests")
    assert "REPO_ARCHIVED" in codes(doc)
    assert "STALE_ACTIVITY" in codes(doc)
    assert doc["facts"]["repository"]["stars"]["value"] > 50000  # popularity stays a fact, not a pass


def test_low_star_niche_project_is_info_only(run, replay):
    def niche(d):
        if isinstance(d, dict) and "full_name" in d:
            d["stargazers_count"] = 14
            d["forks_count"] = 1
        return d
    replay.override("api.github.com/repos/psf/requests", niche)
    doc = run("repo", "psf/requests")
    assert sev(doc, "LOW_POPULARITY_SIGNAL") == ["info"]
    assert not any(f["severity"] in ("high", "critical") for f in doc["findings"])


def test_new_repository_flagged(run, replay):
    replay.override("api.github.com/repos/psf/requests",
                    lambda d: {**d, "created_at": iso(10)} if isinstance(d, dict) and "full_name" in d else d)
    assert "NEW_PROJECT" in codes(run("repo", "psf/requests"))


def test_no_license_is_unknown_not_permissive(run, replay):
    replay.override("api.github.com/repos/psf/requests",
                    lambda d: {**d, "license": None} if isinstance(d, dict) and "full_name" in d else d)
    doc = run("repo", "psf/requests")
    assert "NO_LICENSE_DECLARED" in codes(doc)
    assert doc["facts"]["repository"]["license_spdx"]["value"] is None


def test_repo_not_found(run, replay):
    replay.override("api.github.com/repos/psf/requests", lambda d: (404, {"message": "Not Found"}))
    replay.override("securityscorecards", lambda d: (404, None))
    doc = run("repo", "psf/requests")
    assert_envelope(doc)
    assert "REPO_NOT_FOUND" in codes(doc)


def test_scorecard_inconclusive_and_missing(run, replay):
    doc = run("repo", "psf/requests")
    assert "SCORECARD_CHECK_INCONCLUSIVE" in codes(doc)  # real report has a -1 check
    replay.override("securityscorecards", lambda d: (404, None))
    doc2 = run("repo", "psf/requests", mode="refresh")
    assert "SCORECARD_NOT_PUBLISHED" in codes(doc2)
    assert doc2["facts"].get("scorecard", {}).get("value") is None


def test_github_unavailable_is_unknown_not_pass(run, replay):
    replay.override("api.github.com", lambda d: (403, {"message": "forbidden"}))
    doc = run("repo", "psf/requests")
    assert doc["providers"]["github-rest"]["status"] in ("unavailable", "partial")
    assert doc["data_quality"]["missing_fields"]
    assert "NO_LICENSE_DECLARED" not in codes(doc)  # missing data never becomes a negative or positive claim


def test_vulnerable_version_reports_fix(run):
    doc = run("pkg", "npm:minimist@1.2.5")
    assert_envelope(doc)
    vulns = [f for f in doc["findings"] if f["code"] == "KNOWN_VULNERABILITY"]
    assert vulns and vulns[0]["status"] == "applicable_version_match"
    assert vulns[0]["evidence"]["fixed_versions"]
    items = doc["facts"]["vulnerabilities"]["value"]["items"]
    assert all(i["known_exploited"] is False for i in items)  # KEV was checked


def test_known_exploited_is_critical(run, replay):
    def add_alias(d):
        d["aliases"] = [*d.get("aliases", []), "CVE-2021-44228"]
        return d
    replay.override("osv.dev/v1/vulns/GHSA-xvch-5gv4-984h", add_alias)
    doc = run("pkg", "npm:minimist@1.2.5")
    assert sev(doc, "KNOWN_EXPLOITED_VULNERABILITY") == ["critical"]


def test_kev_unavailable_is_unknown(run, replay):
    replay.override("known_exploited_vulnerabilities", lambda d: (500, None))
    doc = run("pkg", "npm:minimist@1.2.5")
    assert "EXPLOITATION_STATUS_UNKNOWN" in codes(doc)
    assert all(i["known_exploited"] is None for i in doc["facts"]["vulnerabilities"]["value"]["items"])


def test_osv_unavailable_never_claims_no_vulnerabilities(run, replay):
    replay.override("querybatch", lambda d, sent: (503, None))
    doc = run("pkg", "npm:minimist@1.2.5")
    assert "VULNERABILITY_DATA_UNAVAILABLE" in codes(doc)
    assert doc["facts"]["vulnerabilities"]["value"] is None
    assert doc["providers"]["osv"]["status"] in ("unavailable", "error")


def test_install_scripts_flagged(run):
    doc = run("pkg", "npm:esbuild@0.24.0")
    assert sev(doc, "INSTALL_SCRIPTS_PRESENT") == ["high"]
    assert "postinstall" in json.dumps(doc["findings"])


def test_unverified_provenance_and_source_mapping(run):
    doc = run("pkg", "cargo:serde@1.0.200")
    assert "SOURCE_MAPPING_UNVERIFIED" in codes(doc)
    assert "PROVENANCE_NOT_CHECKED" in codes(doc)
    assert doc["facts"]["source_mapping"]["value"]["verified"] is False


def test_transitive_vulnerability(run, replay):
    def add_dep(d):
        d["nodes"].append({"versionKey": {"system": "NPM", "name": "minimist", "version": "1.2.5"},
                           "bundled": False, "relation": "INDIRECT", "errors": []})
        d["edges"].append({"fromNode": 1, "toNode": len(d["nodes"]) - 1, "requirement": "^1.2.0"})
        return d

    def batch(d, sent):
        return {"results": [{"vulns": [{"id": "GHSA-xvch-5gv4-984h", "modified": "2024-01-01T00:00:00Z"}]}
                            if q["package"]["name"] == "minimist" else {} for q in sent["queries"]]}
    replay.override("esbuild/versions/0.24.0:dependencies", add_dep).override("querybatch", batch)
    doc = run("pkg", "npm:esbuild@0.24.0")
    trans = [f for f in doc["findings"] if f["code"] == "TRANSITIVE_VULNERABILITY"]
    assert trans and trans[0]["subject"] == "npm:minimist@1.2.5"
    assert "KNOWN_VULNERABILITY" not in codes(doc)


def test_license_imprecise_classifier_only(run):
    doc = run("pkg", "pypi:idna@3.7")
    assert "LICENSE_IMPRECISE" in codes(doc) and "LICENSE_UNKNOWN" not in codes(doc)


def test_missing_license_everywhere_is_unknown(run, replay):
    replay.override("deps.dev/v3/systems/PYPI/packages/idna/versions/3.7", lambda d: {**d, "licenses": []}
                    if d and "licenses" in d else d)
    replay.override("pypi.org/pypi/idna/3.7/json", lambda d: {**d, "info": {**d["info"], "classifiers": []}})
    assert sev(run("pkg", "pypi:idna@3.7"), "LICENSE_UNKNOWN") == ["high"]


def test_version_not_found(run, replay):
    replay.override("registry.npmjs.org/minimist/1.2.5", lambda d: (404, None))
    replay.override("deps.dev/v3/systems/NPM/packages/minimist/versions/1.2.5", lambda d: (404, None))
    doc = run("pkg", "npm:minimist@1.2.5")
    assert "PACKAGE_VERSION_NOT_FOUND" in codes(doc)


def test_offline_with_empty_cache_degrades(run):
    doc = run("pkg", "npm:minimist@1.2.5", mode="offline")
    assert_envelope(doc)
    assert all(p["status"] != "ok" for p in doc["providers"].values())
    assert "VULNERABILITY_DATA_UNAVAILABLE" in codes(doc)


def test_offline_after_online_uses_cache(run, replay):
    run("pkg", "npm:minimist@1.2.5")
    n = len(replay.calls)
    doc = run("pkg", "npm:minimist@1.2.5", mode="offline")
    assert len(replay.calls) == n
    assert "KNOWN_VULNERABILITY" in codes(doc)
