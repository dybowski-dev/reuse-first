import json
import re

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from lib import records
from lib.decision import DECISIONS, EXTERNAL, GATES, validate

NOW = "2026-12-28T12:00:00Z"
SHA = "a" * 40


def rec(fid="one", decision="ADOPT_EXTERNAL", created="2026-12-20T00:00:00Z", **extra):
    out = {
        "feature_id": fid, "created_at": created, "decision": decision, "risk_tier": "T1", "status": "FINAL",
        "feature_brief": {"objective": f"Parse {fid} files"},
        "selected_candidate": {"name": "tiny", "license": "MIT",
                               "package": {"ecosystem": "npm", "name": "tiny", "version": "1.0.0"}},
        "rejected_candidates": [{"name": "oldlib", "reason": "unmaintained"}],
        "decision_rationale": "Small and well tested.",
    }
    out.update(extra)
    return out


def write(folder, name, data):
    (folder / name).write_text(data if isinstance(data, str) else json.dumps(data))


# --- list, brief, session line ------------------------------------------------


def test_list_search_superseded_drafts_and_broken_files(tmp_path):
    write(tmp_path, "one.json", rec())
    write(tmp_path, "one.20261201T101112Z.json", rec())
    write(tmp_path, "two.json", rec("two", "BUILD_FROM_SCRATCH", "2026-12-22T00:00:00Z", selected_candidate=None))
    write(tmp_path, "three.draft.json", rec("three", created="2026-12-01T00:00:00Z"))
    write(tmp_path, "broken.json", "{not json")
    write(tmp_path, "list.json", "[]")
    doc = records.list_decisions(str(tmp_path), [], NOW)
    assert [m["feature_id"] for m in doc["matches"]] == ["two", "one", "three"]
    assert (doc["total"], doc["superseded"], sorted(doc["unreadable"])) == (3, 1, ["broken.json", "list.json"])
    assert doc["matches"][1]["candidate"] == "npm:tiny@1.0.0"
    assert doc["matches"][2]["status"] == "DRAFT"
    assert [m["feature_id"] for m in records.list_decisions(str(tmp_path), ["OLDLIB", "parse", "TWO"], NOW)["matches"]] \
        == ["two"]
    none = records.list_decisions(str(tmp_path), ["zzz"], NOW)
    assert none["matches"] == [] and "No saved decision matches" in records.brief_decisions(none)


def test_candidate_forms():
    assert records._candidate({"selected_candidate": {"repository_url": "https://github.com/o/r.git",
                                                      "source_commit": SHA}}) == "o/r@aaaaaaa"
    assert records._candidate({"selected_candidate": {"internal_paths": ["a.py", "b.py"]}}) == "a.py, b.py"
    assert records._candidate({}) is None


def test_missing_folder(tmp_path):
    doc = records.list_decisions(str(tmp_path / "no"), [], NOW)
    assert doc["total"] == 0 and doc["matches"] == []
    assert records.brief_decisions(doc) == f"No saved decisions in {tmp_path / 'no'}."
    assert records.session_line(str(tmp_path / "no"), NOW) is None


def test_recheck_by_age_and_expired_exception(tmp_path):
    old = "2026-08-30T12:00:00Z"
    exc = [{"gate": "licensing_policy", "result": "UNKNOWN", "exception": {"expiry": "2026-10-01T00:00:00Z"}}]
    write(tmp_path, "old.json", rec("old", created=old))
    for i, decision in enumerate(("REUSE_INTERNAL", "BUILD_FROM_SCRATCH", "NO_GO")):
        write(tmp_path, f"never{i}.json", rec(f"never{i}", decision, old))
    write(tmp_path, "exc.json", rec("exc", "NO_GO", gate_results=exc))
    due = {m["feature_id"]: m["recheck"] for m in records.list_decisions(str(tmp_path), [], NOW)["matches"]}
    assert due == {"old": "120 days old", "exc": "exception for licensing_policy expired 2026-10-01",
                   "never0": None, "never1": None, "never2": None}
    assert records.list_decisions(str(tmp_path), ["parse old"], NOW, recheck_days=200)["matches"][0]["recheck"] is None


def test_session_line_ignores_drafts(tmp_path):
    write(tmp_path, "a.draft.json", rec())
    assert records.session_line(str(tmp_path), NOW) is None
    write(tmp_path, "b.json", rec("b", created="2026-01-01T00:00:00Z"))
    write(tmp_path, "c.json", rec("c"))
    write(tmp_path, "d.json", "\x00")
    assert records.session_line(str(tmp_path), NOW) == (
        "This project has 2 saved reuse decisions, 1 due a recheck. "
        "Search them before researching the same thing again.")
    assert records.session_line(str(tmp_path), "garbage") is not None


def test_brief_shows_twenty(tmp_path):
    for i in range(23):
        write(tmp_path, f"r{i}.json", rec(f"r{i}", feature_brief={"objective": "x\ny" * 200}))
    doc = records.list_decisions(str(tmp_path), [], NOW)
    assert len(doc["matches"][0]["objective"]) <= 160
    text = records.brief_decisions(doc)
    assert "+3 more" in text and text.endswith("0 due a recheck.")
    assert len(text.splitlines()) == 20 * 2 + 2


# --- report -------------------------------------------------------------------


@pytest.mark.parametrize("decision", DECISIONS)
def test_report_every_decision(decision):
    text = records.report_markdown(rec(decision=decision))
    assert f"**Decision: {records.DECISION_WORDS[decision]}" in text.replace("existing project", "existing package")
    assert "Status: complete, nothing is waiting." in text
    assert decision not in text
    assert "## Risks" not in text and "## Checks" not in text


def test_report_full():
    text = records.report_markdown(rec(
        status="PENDING_APPROVAL", risk_tier="T3", pending=[{"kind": "approval"}],
        gate_results=[{"gate": "licensing_policy", "result": "PASS", "evidence": ["E1"]}],
        evidence=[{"id": "E1", "claim": "MIT", "source_url": "https://example.org/a b(c)",
                   "observed_at": NOW}], risks="one risk", unknowns={"a": "b"}, implementation_plan=["step"]))
    assert "`npm:tiny@1.0.0` (licence: MIT). Status: waiting for approval." in text
    assert "| Licence allows our use | Yes | [E1](https://example.org/a%20b%28c%29) |" in text
    assert "A person has to approve this" in text and "1. step" in text
    assert "exposure level T3: privileged" in text


def test_report_hostile_text():
    bad = "a|b\n\n# head `tick` <script>alert(1)</script> [x](javascript:alert(1)) ![i](http://e.test/x.png)"
    text = records.report_markdown(rec(
        feature_id=bad, feature_brief={"objective": bad}, decision_rationale=bad, risks=[bad],
        rejected_candidates=[{"name": bad, "reason": bad}],
        selected_candidate={"name": bad, "license": bad},
        gate_results=[{"gate": bad, "result": bad, "evidence": [bad], "note": bad}],
        evidence=[{"id": "E1", "claim": bad, "source_url": "javascript:alert(1)"},
                  {"id": "E2", "claim": "x", "source_url": "http://e.test/a) <b>\u202e"}]))
    assert "<script" not in text and "<b>" not in text and "\u202e" not in text
    prose = re.sub(r"`[^`\n]*`", "", text.replace("\\`", "").replace("\\[", "").replace("\\]", ""))
    assert re.findall(r"\]\(([^)]*)\)", prose) == ["http://e.test/a%29%20%3Cb%3E%E2%80%AE"]
    assert not any(line.startswith("# head") for line in text.splitlines())
    for line in text.splitlines():
        if line.startswith("|") and "---" not in line:
            cells = len(re.findall(r"(?<!\\)\|", line))
            assert cells in (3, 4), line


JSON = st.recursive(
    st.none() | st.booleans() | st.integers() | st.floats() | st.text(),
    lambda c: st.lists(c, max_size=4) | st.dictionaries(st.text(), c, max_size=4), max_leaves=12)
FIELDS = ("feature_id", "created_at", "decision", "status", "risk_tier", "feature_brief", "selected_candidate",
          "gate_results", "evidence", "risks", "unknowns", "rejected_candidates", "implementation_plan",
          "verification_plan", "decision_rationale", "pending", "blocking_conditions")
NESTED = st.dictionaries(st.sampled_from(("objective", "package", "name", "version", "source_commit", "exception",
                                          "expiry", "gate", "result", "evidence", "id", "claim", "source_url",
                                          "internal_paths", "kind", "license")), JSON, max_size=5)


@settings(max_examples=200, deadline=None)
@given(st.dictionaries(st.sampled_from(FIELDS), JSON | NESTED | st.lists(NESTED, max_size=3)))
def test_report_and_listing_never_raise(value):
    records.report_markdown(value).encode("utf-8")
    entry = records._entry("x.json", value, False, records._when(NOW), 90)
    records._haystack(value)
    records.brief_decisions({"total": 1, "matches": [entry]}).encode("utf-8")


# --- prefill ------------------------------------------------------------------


def fact(value, provider="registry"):
    return {"value": value, "provider": provider, "source_url": f"https://example.org/{provider}", "observed_at": NOW}


def pkg_doc(items=(), osv="ok", licence="MIT", findings=(), deps=True):
    vulns = None if osv != "ok" else {"queried_packages": 2, "transitive_included": True, "items": list(items),
                                      "kev_status": "checked" if items else "not_needed"}
    findings = list(findings)
    if osv != "ok":
        findings.append({"code": "VULNERABILITY_DATA_UNAVAILABLE", "subject": "npm:tiny@1.0.0"})
    if licence is None:
        findings.append({"code": "LICENSE_UNKNOWN", "subject": "npm:tiny@1.0.0"})
    return {
        "command": "package-audit",
        "subject": {"id": "npm:tiny@1.0.0", "ecosystem": "npm", "name": "tiny", "version": "1.0.0"},
        "facts": {
            "license": fact({"depsdev": [licence] if licence else [], "registry": licence}, "derived"),
            "registry_version": fact({"integrity": {"sri": "sha512-abc"}, "published_at": NOW,
                                      "install_scripts": {}, "deprecated": False}),
            "provenance": fact({"registry_attestation_available": False}, "derived"),
            "dependencies": fact({"direct_count": 1, "indirect_count": 0} if deps else None, "deps.dev"),
            "vulnerabilities": fact(vulns, "osv"),
            "source_mapping": fact({"claimed_repository": "git+https://github.com/o/tiny.git", "verified": False}),
        },
        "findings": findings,
        "providers": {"osv": {"status": osv}},
        "data_quality": {"missing_fields": [], "coverage_limitations": ["metadata only"]},
    }


def repo_doc():
    return {
        "command": "repo-audit",
        "facts": {
            "repository": {"full_name": fact("o/tiny", "github-rest"),
                           "html_url": fact("https://github.com/o/tiny", "github-rest"),
                           "license_spdx": fact("MIT", "github-rest"), "archived": fact(False, "github-rest")},
            "recent_commits": fact({"head_sha": SHA, "last_meaningful_commit_at": NOW}, "github-rest"),
        },
        "findings": [], "providers": {"github-rest": {"status": "ok"}}, "data_quality": {},
    }


def gates(record):
    return {g["gate"]: g["result"] for g in record["gate_results"]}


def advisory(severity, ident="GHSA-aaaa-bbbb-cccc", package="npm:tiny@1.0.0", **extra):
    return dict({"ids": [ident], "package": package, "severity": severity, "fixed_versions": ["1.0.1"]}, **extra)


def test_prefill_clean_package():
    record = records.prefill("f", "ADOPT_EXTERNAL", "T1", pkg_doc(), None, NOW)
    g = gates(record)
    assert set(g) == set(GATES)
    assert g["known_vulnerability"] == g["high_severity_vulnerability"] == "PASS"
    assert g["artifact_integrity"] == "PENDING_VERIFICATION"
    for name in ("functional_compatibility", "malicious_behavior", "maintenance_viability", "licensing_policy"):
        assert g[name].startswith("TODO")
    sc = record["selected_candidate"]
    assert sc["license"] == "MIT" and sc["package"]["integrity"] == "sha512-abc" and "source_commit" not in sc
    assert sc["repository_url"] == "https://github.com/o/tiny"
    ids = {e["id"] for e in record["evidence"]}
    assert all(set(x["evidence"]) <= ids for x in record["gate_results"])
    assert len(json.dumps(record, separators=(",", ":"))) < 6000


def test_prefill_kev_and_serious_advisories():
    finding = {"code": "KNOWN_EXPLOITED_VULNERABILITY", "subject": "npm:tiny@1.0.0"}
    record = records.prefill("f", "ADOPT_EXTERNAL", "T2", pkg_doc([advisory("critical", known_exploited=True)],
                                                                    findings=[finding]), None, NOW)
    assert gates(record)["known_vulnerability"] == "FAIL"
    assert "GHSA-aaaa-bbbb-cccc" in gates(record)["high_severity_vulnerability"]
    other = dict(finding, subject="npm:dep@1.0.0")
    record = records.prefill("f", "ADOPT_EXTERNAL", "T2", pkg_doc([advisory("low")], findings=[other]), None, NOW)
    assert gates(record)["known_vulnerability"] == "UNKNOWN"
    assert gates(record)["high_severity_vulnerability"] == "PASS"


@pytest.mark.parametrize("doc", [pkg_doc(osv="unavailable"), pkg_doc(deps=False), None])
def test_prefill_missing_data_never_passes(doc):
    record = records.prefill("f", "ADOPT_EXTERNAL", "T1", doc, None if doc else repo_doc(), NOW)
    assert gates(record)["known_vulnerability"] == "UNKNOWN"
    assert gates(record)["high_severity_vulnerability"] == "UNKNOWN"


def test_prefill_licence_missing_and_disagreement():
    record = records.prefill("f", "ADOPT_EXTERNAL", "T1", pkg_doc(licence=None), None, NOW)
    assert gates(record)["licensing_policy"] == "UNKNOWN"
    assert record["selected_candidate"]["license"].startswith("TODO")
    record = records.prefill("f", "ADOPT_EXTERNAL", "T1", pkg_doc(licence="Apache-2.0"), repo_doc(), NOW)
    assert record["selected_candidate"]["license"].startswith("TODO")


def test_prefill_repo_only():
    record = records.prefill("f", "PORT_COMPONENT", "T1", None, repo_doc(), NOW)
    sc = record["selected_candidate"]
    assert (sc["name"], sc["source_commit"], sc["license"]) == ("o/tiny", SHA, "MIT")
    assert "package" not in sc and sc["source_repository"] == "https://github.com/o/tiny"


@pytest.mark.parametrize("decision", [d for d in DECISIONS if d not in EXTERNAL])
def test_prefill_non_external(decision):
    assert records.prefill("f", decision, "T1", None, None, NOW)["gate_results"] == []


def fill(value, key=""):
    """Stand in for the agent: replace every TODO with a valid answer."""
    if isinstance(value, dict):
        return {k: fill(v, k) for k, v in value.items()}
    if isinstance(value, list):
        return [fill(v, key) for v in value]
    if isinstance(value, str) and value.startswith("TODO"):
        return "PASS" if key == "result" else "filled in"
    return value


@pytest.mark.parametrize("decision", DECISIONS)
def test_filled_prefill_validates(decision):
    record = fill(records.prefill("f", decision, "T2", pkg_doc(), repo_doc(), NOW))
    if decision == "NO_GO":
        record["blocking_conditions"] = ["a licence"]
    for gate in record["gate_results"]:  # the agent cites its own evidence for the judgements it makes
        gate["evidence"] = gate["evidence"] or ["E1"]
    verdict = validate(record, NOW, stage="research")
    assert verdict["errors"] == []
    assert "TODO" not in json.dumps(record)
