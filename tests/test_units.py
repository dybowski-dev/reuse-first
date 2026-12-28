import copy
import json
import subprocess
import sys
from pathlib import Path

import pytest
from conftest import SCRIPTS
from hypothesis import given
from hypothesis import strategies as st
from lib import cvss, decision, identity, policy
from lib.model import ProviderStatus
from providers import osv

EXAMPLE = json.loads((SCRIPTS.parent / "references" / "decision-example.json").read_text())
SHA = "76dfda3dbbe33933fa68700320ad889a3b97aa6a"


# ---------- identity / canonicalization ----------
@pytest.mark.parametrize("text", ["psf/requests", "https://github.com/psf/requests", "github.com/psf/requests.git",
                                  "https://github.com/PSF/requests/", "git@github.com:psf/requests.git"])
def test_canonical_repo_forms(text):
    assert identity.canonical_repo(text).lower() == "psf/requests"


@pytest.mark.parametrize("bad", ["requests", "https://gitlab.com/a/b", "a/b/c/d", "", "../../etc/passwd"])
def test_canonical_repo_rejects(bad):
    with pytest.raises(identity.IdentityError):
        identity.canonical_repo(bad)


def test_parse_package_scoped_and_normalized():
    p = identity.parse_package("npm:@types/Node@20.1.0", True)
    assert (p.name, p.version) == ("@types/node", "20.1.0")
    q = identity.parse_package("PyPI:Zope.Interface@6.0", True)
    assert q.name == "zope-interface" and q.osv_ecosystem == "PyPI" and q.purl.startswith("pkg:pypi/")


@pytest.mark.parametrize("bad", ["npm:lodash", "npm:lodash@^4.0.0", "npm:lodash@>=1", "cobol:x@1", "lodash@1.0.0"])
def test_parse_package_requires_exact_version(bad):
    with pytest.raises(identity.IdentityError):
        identity.parse_package(bad, True)


@given(st.from_regex(r"[A-Za-z0-9][A-Za-z0-9._-]{0,30}", fullmatch=True))
def test_pypi_normalization_idempotent(name):
    once = identity.normalize_name("pypi", name)
    assert identity.normalize_name("pypi", once) == once
    assert "_" not in once and "." not in once and once == once.lower()


@given(st.from_regex(r"[a-z0-9-]{1,20}", fullmatch=True), st.from_regex(r"[a-z0-9_.-]{1,20}", fullmatch=True))
def test_canonical_repo_url_roundtrip(owner, repo):
    if repo in (".", "..") or repo.endswith(".git"):
        return
    try:
        a = identity.canonical_repo(f"{owner}/{repo}")
    except identity.IdentityError:
        return
    assert identity.canonical_repo(f"https://github.com/{a}") == a


# ---------- CVSS ----------
@pytest.mark.parametrize("vector,score", [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    ("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", 3.1),
    ("CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 5.5),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
])
def test_cvss_scores(vector, score):
    assert cvss.base_score(vector) == score


def test_cvss_garbage():
    assert cvss.base_score("CVSS:4.0/AV:N") is None and cvss.base_score("nonsense") is None


# ---------- policy ----------
def test_bundled_yaml_matches_subset_parser():
    text = (SCRIPTS.parent / "config" / "reuse-policy.yaml").read_text()
    yaml = pytest.importorskip("yaml")
    assert policy.parse_subset(text) == yaml.safe_load(text)


def test_policy_overlay_merges(tmp_path):
    p = tmp_path / "p.yaml"
    p.write_text("version: 1\nnetwork:\n  timeout_seconds: 5\n")
    pol, path = policy.load_policy(str(p))
    assert path == str(p) and pol["network"]["timeout_seconds"] == 5 and pol["network"]["retries"] == 3


def test_policy_bad_file(tmp_path):
    with pytest.raises(policy.PolicyError):
        policy.load_policy(str(tmp_path / "missing.yaml"))


# ---------- OSV pagination ----------
def test_osv_querybatch_follows_page_tokens(make_http, transport):
    pkgs = [identity.parse_package("npm:a@1.0.0", True), identity.parse_package("npm:b@1.0.0", True)]
    transport.add("https://api.osv.dev/v1/querybatch",
                  (200, {"results": [{"vulns": [{"id": "V1"}], "next_page_token": "t1"}, {"vulns": [{"id": "V9"}]}]}),
                  (200, {"results": [{"vulns": [{"id": "V2"}]}]}), method="POST")
    from lib.model import Result
    res = Result("x", {"type": "package", "id": "x"})
    hits = osv.query_batch(make_http(), res, pkgs, 1)
    assert hits == {"npm:a@1.0.0": ["V1", "V2"], "npm:b@1.0.0": ["V9"]}
    second = json.loads(transport.calls[1][3])
    assert second["queries"] == [{"package": {"ecosystem": "npm", "name": "a"}, "version": "1.0.0", "page_token": "t1"}]


def test_osv_shape_mismatch_is_unknown(make_http, transport):
    transport.add("https://api.osv.dev/v1/querybatch", (200, {"results": []}), method="POST")
    from lib.model import Result
    res = Result("x", {"type": "package", "id": "x"})
    assert osv.query_batch(make_http(), res, [identity.parse_package("npm:a@1.0.0", True)], 1) is None


def test_provider_status_derivation():
    s = ProviderStatus("p")
    assert s.as_dict()["status"] == "unavailable"
    s.record("a", True)
    s.record("b", False, error="x")
    assert s.as_dict()["status"] == "partial"


# ---------- decision validator ----------
def ext_record(**over):
    rec = copy.deepcopy(EXAMPLE)
    rec.update(decision="ADOPT_EXTERNAL", risk_tier="T2", unknowns=["build reproducibility"])
    rec["selected_candidate"] = {"type": "package", "name": "npm:fast-csv",
                                 "package": {"ecosystem": "npm", "name": "fast-csv", "version": "5.0.2"},
                                 "source_commit": SHA, "license": "MIT"}
    rec["gate_results"] = [{"gate": g, "result": "PASS", "evidence": ["E1"]} for g in decision.GATES]
    rec.update(over)
    return rec


def errs(rec, now="2026-12-15T12:00:00Z"):
    return decision.validate(rec, now)["errors"]


def test_example_record_valid():
    assert decision.validate(EXAMPLE)["valid"]


def test_external_all_pass_valid():
    assert errs(ext_record()) == []


@pytest.mark.parametrize("version", ["^5.0.0", "~5", ">=5", "*", "5.x x"])
def test_range_version_rejected(version):
    rec = ext_record()
    rec["selected_candidate"]["package"]["version"] = version
    assert any("exact" in e for e in errs(rec))


def test_short_sha_rejected():
    rec = ext_record()
    rec["selected_candidate"]["source_commit"] = "76dfda3"
    assert any("full commit SHA" in e for e in errs(rec))


def test_failed_gate_blocks_adoption():
    rec = ext_record()
    rec["gate_results"][2]["result"] = "FAIL"
    assert any("FAILED" in e for e in errs(rec))


def test_unknown_gate_needs_exception():
    rec = ext_record()
    rec["gate_results"][5] = {"gate": "artifact_integrity", "result": "UNKNOWN"}
    assert any("UNKNOWN (not PASS)" in e for e in errs(rec))
    rec["gate_results"][5]["exception"] = {"approver": "lead", "rationale": "registry digest only",
                                           "scope": "fast-csv 5.0.2", "expiry": "2027-01-31T00:00:00Z",
                                           "approved_at": EXAMPLE["created_at"]}
    assert errs(rec) == []
    rec["gate_results"][5]["exception"]["expiry"] = "2026-12-01T00:00:00Z"
    assert any("expired" in e for e in errs(rec))


@pytest.mark.parametrize("gate", decision.NON_WAIVABLE)
def test_non_waivable_gate_cannot_be_excepted(gate):
    rec = ext_record()
    i = decision.GATES.index(gate)
    rec["gate_results"][i] = {"gate": gate, "result": "UNKNOWN",
                              "exception": {"approver": "x", "rationale": "y", "scope": "z",
                                            "expiry": "2027-06-01T00:00:00Z"}}
    assert any("non-waivable" in e for e in errs(rec))


def test_missing_gates_and_t3_approval():
    rec = ext_record(risk_tier="T3")
    rec["gate_results"] = rec["gate_results"][:3]
    e = errs(rec)
    assert any("must report every gate" in x for x in e) and any("must approve" in x for x in e)


def test_build_from_scratch_needs_search_evidence():
    rec = copy.deepcopy(EXAMPLE)
    rec.update(decision="BUILD_FROM_SCRATCH", rejected_candidates=[])
    rec.pop("search_scope", None)
    assert any("search_scope" in e for e in errs(rec))
    rec["search_scope"] = {"internal": ["rg csv"], "external": ["deps.dev npm csv"]}
    assert errs(rec) == []


def test_no_go_needs_blocker():
    rec = copy.deepcopy(EXAMPLE)
    rec["decision"] = "NO_GO"
    assert errs(rec)
    rec["blocking_conditions"] = ["only candidate is AGPL-3.0; policy denies"]
    assert errs(rec) == []


def test_pass_without_evidence_and_bad_confidence():
    rec = copy.deepcopy(EXAMPLE)
    rec["gate_results"][0].pop("evidence")
    rec["evidence"][0]["confidence"] = "certain"
    e = errs(rec)
    assert any("needs evidence" in x for x in e) and any("confidence" in x for x in e)


# ---------- CLI contract ----------
CLI = [sys.executable, "-I", str(SCRIPTS / "reuse_intel.py")]


def cli(*args, **kw):
    fmt = () if "--format" in args else ("--format", "json")
    return subprocess.run([*CLI, *args, *fmt], capture_output=True, text=True, timeout=60, **kw)


def test_cli_invalid_input_exit_2():
    r = cli("package-audit", "npm:lodash@^4")
    assert r.returncode == 2
    doc = json.loads(r.stdout)
    assert doc["error"]["type"] == "invalid_input"


def test_cli_validate_decision(tmp_path):
    good = cli("validate-decision", str(SCRIPTS.parent / "references" / "decision-example.json"))
    assert good.returncode == 0 and json.loads(good.stdout)["valid"] is True
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"decision": "ADOPT_EXTERNAL"}))
    r = cli("validate-decision", str(bad))
    assert r.returncode == 3 and json.loads(r.stdout)["valid"] is False


def test_cli_offline_empty_cache_is_degraded_not_fatal(tmp_path):
    env = {"REUSE_INTEL_CACHE_DIR": str(tmp_path), "PATH": "/usr/bin:/bin"}
    r = cli("--offline", "package-audit", "npm:left-pad@1.3.0", env=env)
    assert r.returncode == 0, r.stderr
    doc = json.loads(r.stdout)
    assert doc["providers"]["osv"]["status"] != "ok"


def test_cli_no_token_leak(tmp_path):
    env = {"REUSE_INTEL_CACHE_DIR": str(tmp_path), "GITHUB_TOKEN": "ghp_SHOULDNOTAPPEAR123", "PATH": "/usr/bin:/bin"}
    r = cli("--offline", "doctor", env=env)
    assert "SHOULDNOTAPPEAR" not in r.stdout + r.stderr
    assert json.loads(r.stdout)["facts"]["auth"]["github_token_present"] is True


def test_cli_compact_format(tmp_path):
    env = {"REUSE_INTEL_CACHE_DIR": str(tmp_path), "PATH": "/usr/bin:/bin"}
    r = cli("--offline", "repo-audit", "psf/requests", "--format", "compact", env=env)
    assert r.returncode == 0
    json.loads(r.stdout)
    assert "\n" not in r.stdout.strip()


def test_batch_isolates_item_errors(tmp_path):
    inp = tmp_path / "c.json"
    inp.write_text(json.dumps({"candidates": ["npm:left-pad@1.3.0", {"type": "package", "id": "npm:bad@^1"},
                                             "psf/requests"]}))
    env = {"REUSE_INTEL_CACHE_DIR": str(tmp_path / "c"), "PATH": "/usr/bin:/bin"}
    r = cli("--offline", "audit-batch", "--input", str(inp), env=env)
    assert r.returncode == 0, r.stderr
    items = json.loads(r.stdout)["results"]
    assert len(items) == 3 and sum(1 for i in items if "error" in i) == 1


def test_scripts_are_stdlib_only():
    banned = ("requests", "httpx", "aiohttp", "urllib3")
    for py in Path(SCRIPTS).rglob("*.py"):
        text = py.read_text()
        for b in banned:
            assert f"import {b}" not in text and f"from {b}" not in text, py


def test_gate_hints():
    from lib.model import finding

    assert finding("KNOWN_VULNERABILITY", "high", "x", {}, "i")["gate_hint"] == "high_severity_vulnerability"
    assert finding("KNOWN_VULNERABILITY", "critical", "x", {}, "i")["gate_hint"] == "known_vulnerability"
    assert finding("LICENSE_UNKNOWN", "high", "x", {}, "i")["gate_hint"] == "licensing_policy"
    assert "gate_hint" not in finding("LOW_POPULARITY_SIGNAL", "info", "x", {}, "i")


def test_save_decision_writes_ignored_record_and_supersedes(tmp_path, monkeypatch, capsys):
    import reuse_intel

    (tmp_path / ".git").mkdir()
    monkeypatch.chdir(tmp_path)
    src = tmp_path / "in.json"
    src.write_text(json.dumps(EXAMPLE))
    assert reuse_intel.main(["save-decision", str(src)]) == 0
    out = json.loads(capsys.readouterr().out)
    saved = tmp_path / ".reuse-decisions" / f"{EXAMPLE['feature_id']}.json"
    stored = json.loads(saved.read_text())
    assert out["saved"] == str(saved) and stored == dict(EXAMPLE, status="FINAL", pending=[])
    assert (saved.parent / ".gitignore").read_text().strip().endswith("*")
    changed = dict(EXAMPLE, decision_rationale="revised", created_at="2026-12-16T00:00:00Z")
    src.write_text(json.dumps(changed))
    assert reuse_intel.main(["save-decision", str(src)]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["superseded"] and len(list(saved.parent.glob("*.json"))) == 2
    assert json.loads(saved.read_text())["decision_rationale"] == "revised"


def test_save_decision_rejects_invalid_and_hostile_ids(tmp_path, monkeypatch, capsys):
    import reuse_intel

    (tmp_path / ".git").mkdir()
    monkeypatch.chdir(tmp_path)
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"decision": "ADOPT_EXTERNAL"}))
    assert reuse_intel.main(["save-decision", str(bad)]) == 3
    out = json.loads(capsys.readouterr().out)
    reports = tmp_path / ".reuse-decisions"
    assert out["saved"] is None and out["draft"] == str(reports / "decision.draft.json")
    assert [f.name for f in reports.glob("*.json")] == ["decision.draft.json"]
    bad.write_text("[1, 2]")
    assert reuse_intel.main(["save-decision", str(bad)]) == 3
    assert json.loads(capsys.readouterr().out)["draft"] is None
    hostile = dict(EXAMPLE, feature_id="../../etc/passwd")
    bad.write_text(json.dumps(hostile))
    assert reuse_intel.main(["save-decision", str(bad)]) == 0
    saved = json.loads(capsys.readouterr().out)["saved"]
    assert saved.startswith(str(tmp_path / ".reuse-decisions")) and "/../" not in saved


def test_validate_decision_reads_stdin(monkeypatch, capsys):
    import io

    import reuse_intel

    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(EXAMPLE)))
    assert reuse_intel.main(["validate-decision", "-"]) == 0


# ---------- two-stage validation and the approval flow (case study 2026-12-16, P1) ----------
NOW = "2026-12-16T12:00:00Z"


def t3_pending():
    """The case-study shape: T3 adoption, integrity deferred to adoption, no approval yet."""
    rec = ext_record(risk_tier="T3", created_at="2026-12-16T10:00:00Z")
    rec["gate_results"][5] = {"gate": "artifact_integrity", "result": "PENDING_VERIFICATION"}
    return rec


def test_research_stage_lists_what_only_a_person_can_settle():
    v = decision.validate(t3_pending(), NOW, stage="research")
    assert v["valid"] and v["status"] == "PENDING_APPROVAL" and v["errors"] == []
    assert sorted(p["kind"] for p in v["pending"]) == ["approval", "verification"]
    strict = decision.validate(t3_pending(), NOW, stage="adoption")
    assert not strict["valid"] and all(e.startswith("pending: ") for e in strict["errors"])


@pytest.mark.parametrize("forged", [
    {"human_approval": "x"},
    {"human_approval": {"approver": "x", "approved_at": NOW}},
])
def test_research_stage_refuses_researcher_approvals(forged):
    v = decision.validate(dict(t3_pending(), **forged), NOW, stage="research")
    assert not v["valid"] and v["status"] == "DRAFT" and any("approve-decision" in e for e in v["errors"])


def test_research_stage_refuses_researcher_exceptions():
    rec = ext_record()
    rec["gate_results"][7] = {"gate": "maintenance_viability", "result": "UNKNOWN",
                              "exception": {k: "x" for k in ("approver", "rationale", "scope", "expiry")}}
    assert any("remove the exception" in e for e in decision.validate(rec, NOW, stage="research")["errors"])
    del rec["gate_results"][7]["exception"]
    v = decision.validate(rec, NOW, stage="research")
    assert v["valid"] and v["status"] == "PENDING_APPROVAL" and v["pending"][0]["gate"] == "maintenance_viability"


@pytest.mark.parametrize("approval,needle", [
    ("x", "must be an object"),
    ({"approver": "x"}, "missing approved_at"),
    ({"approver": " ", "approved_at": NOW}, "missing approver"),
    ({"approver": "x", "approved_at": "yesterday"}, "ISO 8601"),
    ({"approver": "x", "approved_at": "2026-12-01T00:00:00Z"}, "before the record was created"),
    ({"approver": "x", "approved_at": "2027-01-01T00:00:00Z"}, "in the future"),
])
def test_adoption_stage_checks_the_approval_shape(approval, needle):
    rec = dict(t3_pending(), human_approval=approval)
    rec["gate_results"][5] = {"gate": "artifact_integrity", "result": "PASS", "evidence": ["E1"]}
    assert any(needle in e for e in decision.validate(rec, NOW)["errors"])


def test_only_integrity_of_an_external_decision_can_be_deferred():
    rec = ext_record()
    rec["gate_results"][6] = {"gate": "malicious_behavior", "result": "PENDING_VERIFICATION"}
    assert any("only" in e and "PENDING_VERIFICATION" in e for e in decision.validate(rec, NOW, "research")["errors"])


def test_overlong_evidence_claims_are_refused():
    rec = ext_record()
    rec["evidence"][0]["claim"] = "x" * (decision.MAX_CLAIM + 1)
    assert any("one short claim" in e for e in errs(rec))


def _cli(argv, capsys, stdin=None, monkeypatch=None):
    import io

    import reuse_intel

    if stdin is not None:
        monkeypatch.setattr("sys.stdin", io.StringIO(stdin))
    code = reuse_intel.main([*argv, "--format", "json"])
    return code, json.loads(capsys.readouterr().out)


def test_pending_record_is_saved_then_approved_then_verified(tmp_path, monkeypatch, capsys):
    """Accept criterion: saves as pending, adoption refuses it, accepts it after approval and verification."""
    (tmp_path / ".git").mkdir()
    monkeypatch.chdir(tmp_path)
    rec = t3_pending()
    code, out = _cli(["save-decision", "-"], capsys, json.dumps(rec), monkeypatch)
    assert code == 0 and out["status"] == "PENDING_APPROVAL" and len(out["pending"]) == 2
    path = out["saved"]
    assert json.loads(Path(path).read_text())["status"] == "PENDING_APPROVAL"
    code, out = _cli(["validate-decision", path], capsys)
    assert code == 3 and not out["valid"]
    code, out = _cli(["approve-decision", path, "--approver", "Ada"], capsys)
    assert code == 0 and out["status"] == "PENDING_VERIFICATION"
    approval = json.loads(Path(path).read_text())["human_approval"]
    assert approval["approver"] == "Ada" and decision._iso(approval["approved_at"])
    code, out = _cli(["record-verification", path, "--gate", "artifact_integrity", "--result", "PASS",
                      "--evidence", "npm audit signatures: 1 package has a verified registry signature"], capsys)
    assert code == 0 and out["status"] == "FINAL" and out["valid"]
    code, out = _cli(["validate-decision", path], capsys)
    assert code == 0 and out["valid"]
    stored = json.loads(Path(path).read_text())
    assert stored["gate_results"][5]["result"] == "PASS" and stored["evidence"][-1]["id"] == "V1"


def test_failed_verification_blocks_the_record(tmp_path, monkeypatch, capsys):
    (tmp_path / ".git").mkdir()
    monkeypatch.chdir(tmp_path)
    _, out = _cli(["save-decision", "-"], capsys, json.dumps(t3_pending()), monkeypatch)
    code, out = _cli(["record-verification", out["saved"], "--gate", "artifact_integrity", "--result", "FAIL",
                      "--evidence", "npm audit signatures: 1 package has an invalid signature"], capsys)
    assert code == 3 and out["status"] == "BLOCKED"


def test_exception_is_recorded_by_approve_decision(tmp_path, monkeypatch, capsys):
    (tmp_path / ".git").mkdir()
    monkeypatch.chdir(tmp_path)
    rec = ext_record()
    rec["gate_results"][7] = {"gate": "maintenance_viability", "result": "UNKNOWN"}
    _, out = _cli(["save-decision", "-"], capsys, json.dumps(rec), monkeypatch)
    path = out["saved"]
    base = ["approve-decision", path, "--approver", "Ada", "--gate", "maintenance_viability"]
    with pytest.raises(SystemExit):
        _cli(base[:2], capsys)
    code, out = _cli(base + ["--rationale", "r"], capsys)
    assert code == 2 and "--scope" in out["error"]["message"]
    code, out = _cli(base + ["--rationale", "r", "--scope", "s", "--expiry", "2020-01-01"], capsys)
    assert code == 2 and "future" in out["error"]["message"]
    code, out = _cli(base + ["--rationale", "single maintainer", "--scope", "5.0.2", "--expiry", "2099-01-01"],
                     capsys)
    assert code == 0 and out["status"] == "FINAL"
    code, out = _cli(["approve-decision", path, "--approver", "Ada", "--gate", "licensing_policy",
                      "--rationale", "r", "--scope", "s", "--expiry", "2099-01-01"], capsys)
    assert code == 2 and "not UNKNOWN" in out["error"]["message"]


def test_approval_commands_refuse_drafts_and_outside_paths(tmp_path, monkeypatch, capsys):
    (tmp_path / ".git").mkdir()
    monkeypatch.chdir(tmp_path)
    _, out = _cli(["save-decision", "-"], capsys, json.dumps({"feature_id": "f"}), monkeypatch)
    code, err = _cli(["approve-decision", out["draft"], "--approver", "Ada"], capsys)
    assert code == 2 and "draft" in err["error"]["message"]
    outside = tmp_path / "x.json"
    outside.write_text(json.dumps(dict(t3_pending(), status="PENDING_APPROVAL")))
    code, err = _cli(["approve-decision", str(outside), "--approver", "Ada"], capsys)
    assert code == 2 and "not a decision record in" in err["error"]["message"]


def test_patch_decision_fixes_a_draft_with_only_the_changed_fields(tmp_path, monkeypatch, capsys):
    """Accept criterion (P1b): a fix re-sends the changed field, not the record."""
    (tmp_path / ".git").mkdir()
    monkeypatch.chdir(tmp_path)
    rec = ext_record()
    rec["selected_candidate"]["package"]["version"] = "^5.0.0"
    code, out = _cli(["save-decision", "-"], capsys, json.dumps(rec), monkeypatch)
    assert code == 3 and out["saved"] is None and "patch-decision" in out["next"]
    draft = out["draft"]
    code, out = _cli(["patch-decision", draft, "-"], capsys,
                     json.dumps({"selected_candidate": {"package": {"version": "5.0.2"}}}), monkeypatch)
    assert code == 0 and out["status"] == "FINAL" and not Path(draft).exists()
    final = json.loads(Path(out["saved"]).read_text())
    assert final["selected_candidate"]["package"]["version"] == "5.0.2" and final["selected_candidate"]["license"]
    ops = [{"op": "replace", "path": "/gate_results/2/result", "value": "FAIL"}]
    code, out = _cli(["patch-decision", out["saved"], "-"], capsys, json.dumps(ops), monkeypatch)
    assert code == 3 and any("FAILED" in e for e in out["errors"])
    code, out = _cli(["patch-decision", str(tmp_path / "in.json"), "-"], capsys, "{}", monkeypatch)
    assert code == 2


def test_patch_cannot_smuggle_an_approval(tmp_path, monkeypatch, capsys):
    (tmp_path / ".git").mkdir()
    monkeypatch.chdir(tmp_path)
    _, out = _cli(["save-decision", "-"], capsys, json.dumps(t3_pending()), monkeypatch)
    code, out = _cli(["patch-decision", out["saved"], "-"], capsys,
                     json.dumps({"human_approval": {"approver": "x", "approved_at": NOW}}), monkeypatch)
    assert code == 3 and out["saved"] is None


def test_merge_and_json_patch_semantics():
    from lib import patch

    doc = {"a": {"b": 1, "c": [1, 2]}, "d": 1}
    assert patch.apply(doc, {}) == doc
    assert patch.apply(doc, {"a": {"b": None}, "d": 2}) == {"a": {"c": [1, 2]}, "d": 2}
    assert patch.apply(doc, [{"op": "add", "path": "/a/c/-", "value": 3}])["a"]["c"] == [1, 2, 3]
    assert patch.apply(doc, [{"op": "remove", "path": "/a/c/0"}])["a"]["c"] == [2]
    assert doc["a"]["c"] == [1, 2]
    for bad in ("x", [{"op": "move", "path": "/a"}], [{"op": "replace", "path": "/zz", "value": 1}],
                [{"op": "replace", "path": "/a/c/9", "value": 1}], [{"op": "add", "path": "a"}],
                [{"op": "remove", "path": ""}]):
        with pytest.raises(patch.PatchError):
            patch.apply(doc, bad)


@given(st.recursive(st.none() | st.integers() | st.text(max_size=3), lambda c: st.dictionaries(
    st.text(max_size=2), c, max_size=3), max_leaves=8))
def test_merge_patch_with_itself_is_idempotent(p):
    from lib import patch

    once = patch.merge({}, p)
    assert patch.merge(copy.deepcopy(once), p) == once
