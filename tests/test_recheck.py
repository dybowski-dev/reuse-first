"""recheck-decision: adopt-and-adapt's revalidation precondition, replayed from recorded responses."""

import json

import pytest
from lib import recheck
from lib.cache import Cache
from lib.http import Http
from test_audits import Replay

SHA = "0" * 39 + "1"


def esbuild_record(run_audit, **over):
    facts = run_audit()["facts"]
    sri = facts["registry_version"]["value"]["integrity"]["sri"]
    ghsa = [i["ids"][0] for i in facts["vulnerabilities"]["value"]["items"]]
    gates = [{"gate": g, "result": "PASS", "evidence": ["E1"]} for g in (
        "functional_compatibility", "runtime_architecture", "licensing_policy", "known_vulnerability",
        "high_severity_vulnerability", "artifact_integrity", "malicious_behavior", "maintenance_viability")]
    rec = {
        "schema_version": "1.0.0", "feature_id": "bundler", "created_at": "2026-12-15T00:00:00Z",
        "feature_brief": {"objective": "bundle", "acceptance_criteria": ["a"], "constraints": {}},
        "risk_tier": "T1", "decision": "ADOPT_EXTERNAL",
        "selected_candidate": {"name": "evanw/esbuild", "license": "MIT",
                               "package": {"ecosystem": "npm", "name": "esbuild", "version": "0.24.0",
                                           "integrity": sri}},
        "gate_results": gates,
        "evidence": [{"id": "E1", "claim": "c", "provider": "osv", "observed_at": "2026-12-15T00:00:00Z",
                      "source_url": "https://osv.dev", "confidence": "high"}],
        "risks": [f"{ghsa[0]} dev-server only; mitigated"], "unknowns": ["x"], "rejected_candidates": [],
        "implementation_plan": ["add"], "verification_plan": ["test"], "decision_rationale": "r",
    }
    rec["selected_candidate"].update(over.pop("candidate", {}))
    rec.update(over)
    return rec


@pytest.fixture
def http(tmp_path):
    def make(replay):
        return Http(Cache(tmp_path / "recheck-cache"), transport=replay, sleep=lambda s: None, retries=0)
    return make


@pytest.fixture
def baseline(run):
    return lambda: run("package", "npm:esbuild@0.24.0", tier="T1")


def test_unchanged_candidate_proceeds(http, policy, baseline):
    out = recheck.recheck(http(Replay()), policy, esbuild_record(baseline))
    assert out["changed"] == [], out["checks"]
    assert out["verdict"] in ("PROCEED", "PROCEED_WITH_UNKNOWNS")
    assert {c["check"] for c in out["checks"]} >= {"record_valid", "package_version_resolves", "artifact_integrity",
                                                   "package_license", "vulnerabilities"}


def test_digest_change_stops(http, policy, baseline):
    rec = esbuild_record(baseline, candidate={"package": {"ecosystem": "npm", "name": "esbuild", "version": "0.24.0",
                                                          "integrity": "sha512-AAAA"}})
    out = recheck.recheck(http(Replay()), policy, rec)
    assert "artifact_integrity" in out["changed"] and out["verdict"] == "STOP_RERUN_RESEARCH"


def test_new_advisory_stops(http, policy, baseline):
    rec = esbuild_record(baseline, risks=[])  # record never mentions the advisory
    out = recheck.recheck(http(Replay()), policy, rec)
    assert "vulnerabilities" in out["changed"]


def test_license_change_stops(http, policy, baseline):
    out = recheck.recheck(http(Replay()), policy, esbuild_record(baseline, candidate={"license": "Apache-2.0"}))
    assert "package_license" in out["changed"]


def test_osv_down_is_unknown_not_same(http, policy, baseline):
    rec = esbuild_record(baseline)
    rp = Replay().override("api.osv.dev", lambda d: (503, None))
    out = recheck.recheck(http(rp), policy, rec)
    vul = next(c for c in out["checks"] if c["check"] == "vulnerabilities")
    assert vul["status"] == "unknown" and out["verdict"] != "PROCEED"


def test_non_external_decision_refused(http, policy, baseline):
    out = recheck.recheck(http(Replay()), policy, esbuild_record(baseline, decision="BUILD_FROM_SCRATCH"))
    assert out["verdict"] == "STOP_RERUN_RESEARCH" and "external_decision" in out["changed"]


def test_invalid_record_stops(http, policy, baseline):
    rec = esbuild_record(baseline)
    rec["gate_results"][3]["result"] = "FAIL"
    out = recheck.recheck(http(Replay()), policy, rec)
    assert "record_valid" in out["changed"]


def repo_record(baseline, sha=SHA):
    return esbuild_record(baseline, candidate={"name": "psf/requests", "repository_url": "https://github.com/psf/requests",
                                               "source_commit": sha, "license": "Apache-2.0", "package": None})


def test_repo_commit_present(http, policy, baseline):
    rp = Replay().override("/commits/" + SHA, lambda d: (200, {"sha": SHA}))
    out = recheck.recheck(http(rp), policy, repo_record(baseline))
    assert {c["check"]: c["status"] for c in out["checks"]}["source_commit_exists"] == "same"
    assert {c["check"]: c["status"] for c in out["checks"]}["repository_identity"] == "same"


def test_repo_commit_missing_stops(http, policy, baseline):
    rp = Replay().override("/commits/" + SHA, lambda d: (422, {"message": "No commit found for SHA"}))
    out = recheck.recheck(http(rp), policy, repo_record(baseline))
    assert "source_commit_exists" in out["changed"]


def test_repo_renamed_stops(http, policy, baseline):
    rp = Replay().override("api.github.com/repos/psf/requests", lambda d: {**d, "full_name": "psf/requests2"}
                               if isinstance(d, dict) and "full_name" in d else d)
    rp.override("/commits/" + SHA, lambda d: (200, {"sha": SHA}))
    rp.override("securityscorecards.dev/projects/github.com/psf/requests2", lambda d: (404, None))
    out = recheck.recheck(http(rp), policy, repo_record(baseline))
    assert "repository_identity" in out["changed"]


def test_cli_exit_code(tmp_path, monkeypatch, baseline):
    import reuse_intel

    p = tmp_path / "r.json"
    p.write_text(json.dumps({"decision": "NO_GO"}))
    monkeypatch.setenv("REUSE_INTEL_CACHE_DIR", str(tmp_path / "cache"))
    assert reuse_intel.main(["--offline", "recheck-decision", str(p)]) == 4
