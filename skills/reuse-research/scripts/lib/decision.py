"""Decision-record validation: the schema and the gate rules.

Two stages. *research* is what the read-only researcher can reach: what only a person or an adoption-time check can
settle (T3 approval, an exception for an UNKNOWN gate, a deferred integrity check) is listed as `pending`, and
researcher-supplied approvals are refused. *adoption* (adopt-and-adapt, recheck-decision) is strict: nothing may be
pending, and approvals must have the shape `approve-decision` writes.
"""

from __future__ import annotations

import datetime as _dt
import json

DECISIONS = ("REUSE_INTERNAL", "ADOPT_EXTERNAL", "ADAPT_EXISTING", "PORT_COMPONENT", "FORK_UPSTREAM",
             "BUILD_FROM_SCRATCH", "NO_GO")
EXTERNAL = ("ADOPT_EXTERNAL", "ADAPT_EXISTING", "PORT_COMPONENT", "FORK_UPSTREAM")
TIERS = ("T0", "T1", "T2", "T3")
GATE_RESULTS = ("PASS", "FAIL", "UNKNOWN", "NOT_APPLICABLE", "PENDING_VERIFICATION")
GATES = ("functional_compatibility", "runtime_architecture", "licensing_policy", "known_vulnerability",
         "high_severity_vulnerability", "artifact_integrity", "malicious_behavior", "maintenance_viability")
# Malware/compromise, unlawful reuse and unresolved active exploitation cannot be waived.
NON_WAIVABLE = ("malicious_behavior", "licensing_policy", "known_vulnerability")
# Checks that need execution the researcher may not do (npm audit signatures installs a tree); adopt-and-adapt runs
# them in a scratch folder and records the result with record-verification.
DEFERRABLE = ("artifact_integrity",)
STAGES = ("research", "adoption")
CONFIDENCE = ("low", "medium", "high", "max")
MAX_CLAIM = 200  # one short claim plus a URL per evidence item; long prose goes in decision_rationale
MAX_RECORD_CHARS = 12000
# "quick" research skips the separate research agent, so it is limited to low exposure (see validate).
DEPTHS = ("quick", "full")
QUICK_TIERS = ("T0", "T1")
REQUIRED = ("schema_version", "feature_id", "created_at", "feature_brief", "risk_tier", "decision",
            "gate_results", "evidence", "risks", "unknowns", "rejected_candidates", "implementation_plan",
            "verification_plan", "decision_rationale")


def _iso(v) -> bool:
    if not isinstance(v, str):
        return False
    try:
        _dt.datetime.fromisoformat(v.replace("Z", "+00:00"))
    except ValueError:
        return False
    return True


def validate(rec: dict, now: str | None = None, stage: str = "adoption") -> dict:
    """Return {valid, status, errors, pending, warnings}. `pending` items never pass the adoption stage."""
    if stage not in STAGES:
        raise ValueError(f"stage must be one of {STAGES}")
    errors: list[str] = []
    warnings: list[str] = []
    pending: list[dict] = []
    if not isinstance(rec, dict):
        return {"valid": False, "status": "DRAFT", "errors": ["record must be a JSON object"], "pending": [],
                "warnings": []}
    research = stage == "research"
    if research and "human_approval" in rec:
        errors.append("remove human_approval: the main session adds it with approve-decision after the user agrees")
    for k in REQUIRED:
        if k not in rec:
            errors.append(f"missing required field: {k}")
    decision = rec.get("decision")
    if decision not in DECISIONS:
        errors.append(f"decision must be one of {DECISIONS}")
    if rec.get("risk_tier") not in TIERS:
        errors.append(f"risk_tier must be one of {TIERS}")
    if "created_at" in rec and not _iso(rec["created_at"]):
        errors.append("created_at must be ISO 8601")

    todo = list(_todos(rec))
    if todo:
        errors.append("still to fill in: " + ", ".join(todo))
    brief = rec.get("feature_brief") or {}
    if not isinstance(brief, dict):
        errors.append("feature_brief must be an object")
        brief = {}
    if "depth" in rec and rec["depth"] not in DEPTHS:
        errors.append(f"depth must be one of {DEPTHS}")
    if rec.get("depth") == "quick":
        if rec.get("risk_tier") not in QUICK_TIERS:
            errors.append(f"quick research covers {QUICK_TIERS} only; run full research for {rec.get('risk_tier')}")
        if brief.get("security_sensitive") is not False:
            errors.append("quick research needs feature_brief.security_sensitive: false (true or unsure: full research)")
    for k in ("objective", "acceptance_criteria", "constraints"):
        if k not in brief:
            errors.append(f"feature_brief.{k} is required")

    gates = rec.get("gate_results") or []
    by_gate: dict[str, dict] = {}
    for i, g in enumerate(gates):
        name, result = g.get("gate"), g.get("result")
        if name not in GATES:
            errors.append(f"gate_results[{i}].gate must be one of {GATES}")
        if result not in GATE_RESULTS:
            errors.append(f"gate_results[{i}].result must be one of {GATE_RESULTS}")
        if result in ("PASS", "FAIL") and not g.get("evidence"):
            errors.append(f"gate_results[{i}] ({name}) {result} needs evidence")
        if result == "PENDING_VERIFICATION" and (name not in DEFERRABLE or decision not in EXTERNAL):
            errors.append(f"gate_results[{i}] ({name}): only {DEFERRABLE} of an external decision can be "
                          "PENDING_VERIFICATION")
        if research and "exception" in g:
            errors.append(f"gate {name}: remove the exception; leave the gate UNKNOWN and the main session records "
                          "the user's exception with approve-decision")
        if name:
            by_gate[name] = g

    for i, e in enumerate(rec.get("evidence") or []):
        for k in ("claim", "provider", "observed_at", "confidence"):
            if k not in e:
                errors.append(f"evidence[{i}].{k} is required")
        if "source_url" not in e:
            warnings.append(f"evidence[{i}] has no source_url")
        if e.get("confidence") not in CONFIDENCE:
            errors.append(f"evidence[{i}].confidence must be one of {CONFIDENCE}")
        if len(str(e.get("claim") or "")) > MAX_CLAIM:
            errors.append(f"evidence[{i}].claim is {len(str(e['claim']))} chars; keep it to one short claim "
                          f"(<= {MAX_CLAIM}) and put the link in source_url")

    if decision in EXTERNAL:
        sc = rec.get("selected_candidate")
        if not isinstance(sc, dict):
            errors.append(f"{decision} requires selected_candidate")
            sc = {}
        pkg = sc.get("package") or {}
        if not (sc.get("source_commit") or pkg.get("version")):
            errors.append("selected_candidate needs an immutable source_commit or an exact package.version")
        if pkg and not pkg.get("version"):
            errors.append("selected_candidate.package.version must be exact")
        if pkg.get("version") and any(c in str(pkg["version"]) for c in "^~<>=* "):
            errors.append("selected_candidate.package.version must be exact, not a range")
        if sc.get("source_commit") and not _is_sha(sc["source_commit"]):
            errors.append("selected_candidate.source_commit must be a full commit SHA (40/64 hex)")
        if not sc.get("license"):
            errors.append("selected_candidate.license is required (use the identified SPDX id)")
        missing_gates = [g for g in GATES if g not in by_gate]
        if missing_gates:
            errors.append(f"{decision} must report every gate; missing: {missing_gates}")
        for name, g in by_gate.items():
            if g.get("result") == "FAIL":
                errors.append(f"gate {name} FAILED: {decision} is not allowed (choose another candidate or NO_GO)")
            elif g.get("result") == "UNKNOWN":
                exc = g.get("exception")
                if name in NON_WAIVABLE and g.get("non_waivable_condition", True):
                    errors.append(f"gate {name} is UNKNOWN and cannot be excepted while the non-waivable condition "
                                  "applies; set non_waivable_condition=false only if evidence rules it out, else NO_GO")
                elif not exc:
                    pending.append({"kind": "exception", "gate": name,
                                    "todo": f"gate {name} is UNKNOWN (not PASS): the user must accept the risk "
                                            f"(approve-decision --gate {name}) or the gate must be resolved"})
                elif not research:
                    errors.extend(_approval_errors(exc, f"gate {name} exception", rec, now,
                                                   ("approver", "rationale", "scope", "expiry", "approved_at")))
                    if _iso(exc.get("expiry")) and _iso(now) and _ts(exc["expiry"]) < _ts(now):
                        errors.append(f"gate {name} exception expired at {exc['expiry']}")
            elif g.get("result") == "PENDING_VERIFICATION":
                pending.append({"kind": "verification", "gate": name,
                                "todo": f"gate {name}: run the integrity check at adoption, then record-verification "
                                        f"--gate {name}"})
        if rec.get("risk_tier") in ("T2", "T3") and not rec.get("verification_plan"):
            errors.append("T2/T3 external adoption needs a verification_plan")
        if rec.get("risk_tier") == "T3" and not research:
            if "human_approval" not in rec:
                pending.append({"kind": "approval", "gate": None,
                                "todo": "T3 adoption: the user must approve it (approve-decision --approver NAME)"})
            else:
                errors.extend(_approval_errors(rec["human_approval"], "human_approval", rec, now,
                                               ("approver", "approved_at")))
        elif rec.get("risk_tier") == "T3":
            pending.append({"kind": "approval", "gate": None,
                            "todo": "T3 adoption: the user must approve it (approve-decision --approver NAME)"})
    elif decision == "BUILD_FROM_SCRATCH":
        if not rec.get("rejected_candidates") and not rec.get("search_scope"):
            errors.append("BUILD_FROM_SCRATCH must record rejected_candidates or the search_scope that found none")
    elif decision == "NO_GO":
        if not any(g.get("result") in ("FAIL", "UNKNOWN") for g in gates) and not rec.get("blocking_conditions"):
            errors.append("NO_GO must name failed/unknown gates or blocking_conditions")
    elif decision == "REUSE_INTERNAL":
        if not (rec.get("selected_candidate") or {}).get("internal_paths"):
            warnings.append("REUSE_INTERNAL should list selected_candidate.internal_paths")

    for i, r in enumerate(rec.get("rejected_candidates") or []):
        if not r.get("reason"):
            errors.append(f"rejected_candidates[{i}] needs a reason")
    if decision in EXTERNAL and not rec.get("unknowns"):
        warnings.append("no unknowns recorded; confirm that every provider returned complete data")
    size = len(_compact(rec))
    if size > MAX_RECORD_CHARS:
        warnings.append(f"record is {size} chars (target <= {MAX_RECORD_CHARS}): shorten evidence and plans")
    if not research and pending:
        errors.extend(f"pending: {p['todo']}" for p in pending)
    return {"valid": not errors, "status": status(errors, pending), "errors": errors, "pending": pending,
            "warnings": warnings}


def status(errors: list, pending: list[dict]) -> str:
    if any(not e.startswith("pending: ") for e in errors):
        return "DRAFT"
    if any(p["kind"] in ("approval", "exception") for p in pending):
        return "PENDING_APPROVAL"
    return "PENDING_VERIFICATION" if pending else "FINAL"


def _approval_errors(obj, what: str, rec: dict, now: str | None, keys: tuple) -> list[str]:
    """Shape of what approve-decision writes: named approver, ISO times, approved after the record was made."""
    if not isinstance(obj, dict):
        return [f"{what} must be an object {{{', '.join(keys)}}} written by approve-decision"]
    out = [f"{what} missing {k}" for k in keys if not (isinstance(obj.get(k), str) and obj[k].strip())]
    for k in ("approved_at", "expiry"):
        if k in keys and obj.get(k) and not _iso(obj[k]):
            out.append(f"{what}.{k} must be ISO 8601")
    at = obj.get("approved_at")
    if _iso(at) and _iso(rec.get("created_at")) and _ts(at) < _ts(rec["created_at"]):
        out.append(f"{what}.approved_at is before the record was created")
    if _iso(at) and now and _iso(now) and _ts(at) > _ts(now) + 300:
        out.append(f"{what}.approved_at is in the future")
    return out


def _ts(v: str) -> float:
    d = _dt.datetime.fromisoformat(v.replace("Z", "+00:00"))
    return (d if d.tzinfo else d.replace(tzinfo=_dt.timezone.utc)).timestamp()


def _compact(rec) -> str:
    return json.dumps({k: v for k, v in rec.items() if k not in ("status", "pending")}, separators=(",", ":"),
                      default=str)


def _todos(node, path: str = ""):
    """JSON pointers of every value `draft` left for the agent to judge."""
    if isinstance(node, str):
        if node.startswith("TODO"):
            yield path
    elif isinstance(node, dict):
        for k, v in node.items():
            if k not in ("status", "pending"):
                yield from _todos(v, f"{path}/{str(k).replace('~', '~0').replace('/', '~1')}")
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from _todos(v, f"{path}/{i}")


def _is_sha(s: str) -> bool:
    return isinstance(s, str) and len(s) in (40, 64) and all(c in "0123456789abcdef" for c in s.lower())
