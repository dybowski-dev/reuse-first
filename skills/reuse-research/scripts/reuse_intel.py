#!/usr/bin/env python3
"""reuse-intel: read-only repository and package intelligence for the reuse-research skill.

Prints short text by default (--format brief); --format json gives the full document. Diagnostics go to stderr.
Exit codes: 0 = ran (findings are in the JSON, even negative ones); 1 = runtime failure;
2 = invalid input; 3 = the decision record is invalid (save-decision then keeps it as <feature_id>.draft.json);
4 = recheck-decision found the candidate changed.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import sys
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from lib import audits, brief, patch, recheck, records  # noqa: E402
from lib.cache import Cache  # noqa: E402
from lib.decision import (  # noqa: E402
    DECISIONS, EXTERNAL, GATES, MAX_CLAIM, NON_WAIVABLE, _iso, _todos, _ts, validate,
)
from lib.http import Http, ProviderError  # noqa: E402
from lib.identity import IdentityError  # noqa: E402
from lib.model import SCHEMA_VERSION, TOOL_VERSION, Result, now_iso  # noqa: E402
from lib.policy import PolicyError, load_policy, project_root, report_dir  # noqa: E402
from providers import github, search  # noqa: E402

EXIT_OK, EXIT_RUNTIME, EXIT_INPUT, EXIT_INVALID_RECORD = 0, 1, 2, 3
EXIT_CHANGED = 4  # recheck-decision: candidate changed since research; re-run it


def build_http(policy: dict, args) -> Http:
    net = policy["network"]
    mode = "offline" if args.offline else ("refresh" if args.refresh else "normal")
    return Http(Cache(), mode=mode, timeout=float(net["timeout_seconds"]), retries=int(net["retries"]),
                max_wait=float(net["max_rate_limit_wait_seconds"]))


BRIEF = {"find": search.brief, "decisions": records.brief_decisions}


def emit(doc: dict, fmt: str) -> None:
    if fmt == "summary":
        sys.stdout.write(summary(doc) + "\n")
        return
    if fmt == "brief":
        fn = BRIEF.get(doc.get("command"))
        text = fn(doc) if fn and "error" not in doc else brief.render(doc)
        if text is not None:
            sys.stdout.write(text + "\n")
            return
    # A document without a short view (saving, validating, rechecking) is small already: print it as one JSON line.
    json.dump(doc, sys.stdout, indent=2 if fmt == "json" else None, sort_keys=False, default=str)
    sys.stdout.write("\n")


def summary(doc: dict) -> str:
    """Compact human view for terminals; the JSON is the contract."""
    if "results" in doc:
        return "\n\n".join(summary(r) for r in doc["results"])
    lines = [f"{doc.get('command')} {(doc.get('subject') or {}).get('id')}  ({doc.get('collected_at')})"]
    for name, p in (doc.get("providers") or {}).items():
        lines.append(f"  provider {name}: {p['status']}" + (" (stale)" if p.get("stale") else "")
                     + (f" errors={len(p['errors'])}" if p.get("errors") else ""))
    for f in doc.get("findings") or []:
        lines.append(f"  [{f['severity']}] {f['code']} {f.get('subject')}")
    dq = doc.get("data_quality") or {}
    for k in ("missing_fields", "stale_fields", "coverage_limitations"):
        if dq.get(k):
            lines.append(f"  {k}: {len(dq[k])}")
    for w in doc.get("warnings") or []:
        lines.append(f"  warning: {w}")
    return "\n".join(lines)


def cmd_doctor(policy: dict, policy_path: str | None, args) -> dict:
    res = Result("doctor", {"type": "environment"})
    http = Http(Cache(), mode="offline" if args.offline else "refresh", timeout=10, retries=0)
    res.facts["runtime"] = {"python": platform.python_version(), "implementation": platform.python_implementation(),
                            "platform": platform.platform()}
    res.facts["versions"] = {"schema_version": SCHEMA_VERSION, "tool_version": TOOL_VERSION,
                             "policy_version": policy.get("policy_version"), "policy_path": policy_path}
    cache = Cache()
    try:
        cache.root.mkdir(parents=True, exist_ok=True)
        writable = os.access(cache.root, os.W_OK)
    except OSError:
        writable = False
    res.facts["cache"] = {"path": str(cache.root), "writable": writable}
    res.facts["auth"] = {"github_token_present": github.token() is not None,
                         "github_token_source": ("REUSE_INTEL_GITHUB_TOKEN" if os.environ.get("REUSE_INTEL_GITHUB_TOKEN")
                                                 else ("GITHUB_TOKEN" if os.environ.get("GITHUB_TOKEN") else None))}
    try:
        import yaml  # type: ignore # noqa: F401

        res.facts["yaml_parser"] = "PyYAML"
    except ImportError:
        res.facts["yaml_parser"] = "builtin-subset"
    probes = [
        ("github-rest", "https://api.github.com/rate_limit", github.headers()),
        ("openssf-scorecard", "https://api.securityscorecards.dev/projects/github.com/ossf/scorecard", {}),
        ("deps.dev", "https://api.deps.dev/v3/systems/npm/packages/left-pad", {}),
        ("osv", "https://api.osv.dev/v1/vulns/GHSA-vh95-rmgr-6w4m", {}),
        ("registry", "https://pypi.org/pypi/pip/json", {}),
    ]
    states = {name: res.provider(name) for name, _, _ in probes}  # created here so the order never varies

    def probe(item) -> dict:
        name, url, hdrs = item
        try:
            r = http.get(states[name], "doctor.probe", url, 0, hdrs)
        except ProviderError as exc:
            return {"reachable": False, "error": str(exc)}
        out = {"reachable": True, "http_status": r.status}
        if name == "github-rest" and isinstance(r.data, dict):
            core = (r.data.get("resources") or {}).get("core") or {}
            out["rate_limit"] = {"limit": core.get("limit"), "remaining": core.get("remaining"),
                                 "reset_epoch": core.get("reset")}
        return out

    with ThreadPoolExecutor(max_workers=len(probes)) as pool:
        reach = {item[0]: out for item, out in zip(probes, pool.map(probe, probes))}
    reach["cisa-kev"] = {"reachable": None, "note": "catalog is ~1.5 MB; fetched on demand when CVEs need "
                                                    "correlation, not probed by doctor"}
    res.facts["reachability"] = reach
    return res.as_dict()


def read_json(path: str):
    """`-` reads stdin, so the read-only agent can pass JSON through a quoted heredoc without writing files."""
    if path == "-":
        return json.load(sys.stdin)
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


STAMPED = ("status", "pending")  # written by this CLI from validation, never trusted from input


MANIFESTS = {"package.json": "npm", "pyproject.toml": "pypi", "requirements.txt": "pypi", "setup.py": "pypi",
             "Cargo.toml": "cargo", "go.mod": "go", "pom.xml": "maven", "build.gradle": "maven",
             "build.gradle.kts": "maven", "Gemfile": "rubygems", "Directory.Packages.props": "nuget"}


def project_ecosystems() -> list[str]:
    """Where to search when the caller does not say: the ecosystems this project already uses, and GitHub."""
    found = [eco for d in {os.getcwd(), str(project_root() or os.getcwd())} for name, eco in MANIFESTS.items()
             if os.path.isfile(os.path.join(d, name))]
    return [*dict.fromkeys(sorted(found)), "github"]


def _prepare_dir(base: str) -> None:
    os.makedirs(base, exist_ok=True)
    ignore = os.path.join(base, ".gitignore")
    if not os.path.exists(ignore):  # untracked by default; delete this file to track records
        with open(ignore, "w", encoding="utf-8") as fh:
            fh.write("# Reuse decision records are untracked by default. Delete this file to version them.\n*\n")


def _fid(rec) -> str:
    raw = rec.get("feature_id") if isinstance(rec, dict) else None
    return re.sub(r"[^A-Za-z0-9._-]", "-", str(raw or "")).strip(".-") or "decision"


def _bare(rec: dict) -> dict:
    return {k: v for k, v in rec.items() if k not in STAMPED}


def _write(path: str, rec: dict) -> None:
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(rec, fh, indent=2, sort_keys=False)
        fh.write("\n")
    os.replace(tmp, path)


def _stamp(rec: dict, v: dict, status: str | None = None) -> dict:
    return dict(_bare(rec), status=status or v["status"], pending=v["pending"])


def _result(command: str, v: dict, **extra) -> dict:
    out = {"schema_version": SCHEMA_VERSION, "tool_version": TOOL_VERSION, "command": command, "valid": v["valid"],
           "status": v["status"], "errors": v["errors"], "pending": [p["todo"] for p in v["pending"]],
           "warnings": v["warnings"]}
    out.update(extra)
    return out


def cmd_save_decision(policy: dict, rec, directory: str | None) -> tuple[dict, int]:
    """Research-stage save: a valid record is written with its status; an invalid one is kept as a draft."""
    if isinstance(rec, dict):
        rec = _bare(rec)
    v = validate(rec, now_iso(), stage="research")
    base = report_dir(policy, directory)
    if not isinstance(rec, dict):
        return _result("save-decision", v, saved=None, draft=None), EXIT_INVALID_RECORD
    _prepare_dir(base)
    fid = _fid(rec)
    draft = os.path.join(base, f"{fid}.draft.json")
    if not v["valid"]:
        _write(draft, _stamp(rec, v))
        return _result("save-decision", v, saved=None, draft=draft,
                       next=f"fix only what the errors name: patch-decision {draft} - <<'EOF' with a JSON merge "
                            "patch; do not re-send the record"), EXIT_INVALID_RECORD
    target = os.path.join(base, f"{fid}.json")
    superseded = None
    if os.path.exists(target):
        with open(target, encoding="utf-8") as fh:
            try:
                old = json.load(fh)
            except ValueError:
                old = {}
        if not isinstance(old, dict) or _bare(old) != rec:
            old = old if isinstance(old, dict) else {}
            stamp = re.sub(r"[^0-9TZ]", "", str(old.get("created_at") or now_iso()))
            superseded = os.path.join(base, f"{fid}.{stamp}.json")
            os.replace(target, superseded)
    _write(target, _stamp(rec, v))
    if os.path.exists(draft):
        os.remove(draft)
    return _result("save-decision", v, saved=target, superseded=superseded), EXIT_OK


def _in_reports(policy: dict, path: str, directory: str | None = None) -> str:
    real, base = os.path.realpath(path), os.path.realpath(report_dir(policy, directory))
    if not real.startswith(base + os.sep) or not real.endswith(".json"):
        raise IdentityError(f"{path} is not a decision record in {base}")
    return real


def cmd_patch_decision(policy: dict, path: str, change) -> tuple[dict, int]:
    """Apply a merge patch (object) or add/remove/replace operations (array) to a draft or saved record, then save."""
    real = _in_reports(policy, path)
    rec = read_json(real)
    try:
        rec = patch.apply(rec, change)
    except patch.PatchError as exc:
        raise IdentityError(str(exc)) from exc
    out, code = cmd_save_decision(policy, rec, os.path.dirname(real))
    written = out.get("saved") or out.get("draft")
    if real.endswith(".draft.json") and written and os.path.realpath(written) != real and os.path.exists(real):
        os.remove(real)  # the patch renamed the feature; the old draft is now stale
    out["command"] = "patch-decision"
    return out, code


def _load_saved(policy: dict, path: str, directory: str | None) -> tuple[str, dict]:
    real = _in_reports(policy, path, directory)
    if real.endswith(".draft.json"):
        raise IdentityError("this is a draft: the researcher must finish it with patch-decision first")
    rec = read_json(real)
    if not isinstance(rec, dict) or rec.get("status") in (None, "DRAFT"):
        raise IdentityError("not a saved decision record (no status written by save-decision)")
    return real, rec


def _finish(command: str, real: str, rec: dict) -> tuple[dict, int]:
    v = validate(_bare(rec), now_iso(), stage="adoption")
    blocked = v["status"] == "DRAFT"
    _write(real, _stamp(rec, v, "BLOCKED" if blocked else None))
    out = _result(command, v, saved=real)
    if blocked:
        out["status"] = "BLOCKED"
    return out, EXIT_INVALID_RECORD if blocked else EXIT_OK


def cmd_approve_decision(policy: dict, args) -> tuple[dict, int]:
    """Main session only, after the user agreed in this conversation: record who approved, and when."""
    real, rec = _load_saved(policy, args.path, args.dir)
    approver = (args.approver or "").strip()
    if not approver:
        raise IdentityError("--approver must name the person who approved")
    if rec.get("decision") not in EXTERNAL:
        raise IdentityError(f"{rec.get('decision')} adopts nothing; there is nothing to approve")
    now = now_iso()
    if args.gate:
        for k in ("rationale", "scope", "expiry"):
            if not (getattr(args, k) or "").strip():
                raise IdentityError(f"an exception for gate {args.gate} needs --{k}")
        if not _iso(args.expiry) or _ts(args.expiry) <= _ts(now):
            raise IdentityError("--expiry must be an ISO 8601 date in the future")
        gate = next((g for g in rec.get("gate_results") or [] if g.get("gate") == args.gate), None)
        if gate is None or gate.get("result") != "UNKNOWN":
            raise IdentityError(f"gate {args.gate} is not UNKNOWN; only an UNKNOWN gate takes an exception")
        if args.gate in NON_WAIVABLE and gate.get("non_waivable_condition", True):
            raise IdentityError(f"gate {args.gate} is non-waivable while its condition applies; no exception possible")
        gate["exception"] = {"approver": approver, "rationale": args.rationale, "scope": args.scope,
                             "expiry": args.expiry, "approved_at": now}
    else:
        rec["human_approval"] = {"approver": approver, "approved_at": now}
    return _finish("approve-decision", real, rec)


def cmd_record_verification(policy: dict, args) -> tuple[dict, int]:
    """Main session only: store the result of an adoption-time check (e.g. npm audit signatures) for one gate."""
    real, rec = _load_saved(policy, args.path, args.dir)
    gate = next((g for g in rec.get("gate_results") or [] if g.get("gate") == args.gate), None)
    if gate is None or gate.get("result") not in ("PENDING_VERIFICATION", "UNKNOWN"):
        raise IdentityError(f"gate {args.gate} is not PENDING_VERIFICATION or UNKNOWN; nothing to verify")
    claim = (args.evidence or "").strip()
    if not claim or len(claim) > MAX_CLAIM:
        raise IdentityError(f"--evidence must be one short claim (1-{MAX_CLAIM} chars), e.g. the check's summary line")
    evidence = rec.setdefault("evidence", [])
    eid = f"V{sum(1 for e in evidence if str(e.get('id', '')).startswith('V')) + 1}"
    item = {"id": eid, "claim": claim, "provider": "adoption-check", "observed_at": now_iso(), "confidence": "high"}
    if args.source_url:
        item["source_url"] = args.source_url
    evidence.append(item)
    gate.update(result=args.result, evidence=[eid])
    gate.pop("exception", None)
    return _finish("record-verification", real, rec)


def cmd_draft(http: Http, policy: dict, args, tier: str) -> tuple[dict, int]:
    """Start a record from audit facts. What needs judgement is left as TODO, which the validator refuses to save."""
    base = report_dir(policy)
    fid = _fid({"feature_id": args.feature_id})
    path = os.path.join(base, f"{fid}.draft.json")
    if os.path.exists(path) and not args.force:
        raise IdentityError(f"{path} exists: change it with patch-decision, or pass --force to start again")
    if args.decision in EXTERNAL and not (args.spec or args.repo):
        raise IdentityError(f"{args.decision} needs a package (ECOSYSTEM:NAME@VERSION), --repo OWNER/REPO, or both")
    pkg = audits.package_audit(http, policy, args.spec, tier).as_dict() if args.spec else None
    if pkg and any(f["code"] == "PACKAGE_VERSION_NOT_FOUND" for f in pkg["findings"]):
        raise IdentityError(f"{args.spec} does not exist; nothing was written")
    repo = audits.repo_audit(http, policy, args.repo, tier).as_dict() if args.repo else None
    rec = records.prefill(fid, args.decision, tier, pkg, repo, now_iso())
    rec["depth"] = args.depth
    if args.depth == "quick":
        rec["feature_brief"]["security_sensitive"] = False
    v = validate(rec, now_iso(), stage="research")
    _prepare_dir(base)
    _write(path, _stamp(rec, v))
    return {"command": "draft", "draft": path, "gates": {g["gate"]: g["result"] for g in rec["gate_results"]},
            "fill_in": {p: _at(rec, p) for p in _todos(rec)},
            "next": f"patch-decision {path} - <<'EOF' with a JSON array, one item per path above: "
                    '{"op":"replace","path":"/decision_rationale","value":"..."}. '
                    "It saves the record when nothing is left to fill in."}, EXIT_OK


def _at(node, pointer: str):
    for part in pointer.split("/")[1:]:
        part = part.replace("~1", "/").replace("~0", "~")
        node = node[int(part)] if isinstance(node, list) else node[part]
    return node


def cmd_check(http: Http, policy: dict, specs: list[str], tier: str) -> dict:
    return _run_many(policy, "check", specs, lambda spec: audits.check(http, policy, spec, tier).as_dict())


def _run_many(policy: dict, command: str, jobs: list, run, label=str) -> dict:
    """Run every job, keep the input order, and report a failed subject without losing the others."""
    def safe(job):
        try:
            return run(job)
        except IdentityError as exc:
            return {"command": command, "subject": {"id": label(job)},
                    "error": {"type": "invalid_input", "message": str(exc)}}
        except Exception as exc:  # keep other results when one subject fails
            return {"command": command, "subject": {"id": label(job)}, "error": {"type": "runtime", "message": repr(exc)}}

    workers = max(1, int(policy["network"].get("batch_concurrency", 3)))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(safe, jobs))
    return {"schema_version": SCHEMA_VERSION, "tool_version": TOOL_VERSION, "command": command,
            "collected_at": now_iso(), "results": results}


def cmd_batch(http: Http, policy: dict, path: str, tier: str) -> dict:
    data = read_json(path)
    items = data.get("candidates") if isinstance(data, dict) else data
    if not isinstance(items, list) or not items:
        raise IdentityError("batch input must be a non-empty list or {\"candidates\": [...]}")
    jobs = []
    for it in items:
        if isinstance(it, str):
            kind = "repo" if "/" in it and ":" not in it.split("/")[0] else "package"
            ident, t = it, tier
        else:
            kind, ident, t = it.get("type"), it.get("id"), it.get("tier", tier)
        if kind not in ("repo", "package", "package-lookup") or not ident:
            raise IdentityError(f"bad batch item: {it!r}")
        jobs.append((kind, ident, t))

    def run(job):
        kind, ident, t = job
        if kind == "repo":
            return audits.repo_audit(http, policy, ident, t).as_dict()
        if kind == "package":
            return audits.package_audit(http, policy, ident, t).as_dict()
        return audits.package_lookup(http, policy, ident).as_dict()

    return _run_many(policy, "audit-batch", jobs, run, label=lambda job: job[1])


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="reuse_intel.py", description=__doc__.split("\n")[0])
    ap.add_argument("--policy", help="settings file to use (reuse-policy.yaml)")
    ap.add_argument("--offline", action="store_true", help="use only cached answers, no network")
    ap.add_argument("--refresh", action="store_true", help="ask every source again")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(p, tier=True):
        p.add_argument("--format", choices=("brief", "json", "compact", "summary"), default="brief",
                       help="brief (default): short text; json: everything; compact: json on one line")
        if tier:
            p.add_argument("--tier", choices=audits.TIERS, default=None,
                           help="how exposed the code will be: T0 (reference only) to T3 (security-critical); "
                                "default: from the settings")

    p = sub.add_parser("find", help="search registries and GitHub for existing packages")
    p.add_argument("need", help="what you need, in a few words: \"parse cron expressions\"")
    p.add_argument("--in", dest="ecosystems", metavar="ECOSYSTEM[,...]",
                   help=f"where to look: {', '.join(search.SOURCES)} (default: GitHub and what this project uses)")
    p.add_argument("--limit", type=int, default=5, help="hits per source (default 5, at most 10)")
    common(p, tier=False)
    p = sub.add_parser("check", help="licence, advisories and upkeep of any packages and GitHub repositories")
    p.add_argument("specs", nargs="+", metavar="CANDIDATE",
                   help="ECOSYSTEM:NAME[@VERSION] (no version: the latest) or OWNER/REPO")
    common(p)
    p = sub.add_parser("decisions", help="list or search the saved decisions of this project")
    p.add_argument("words", nargs="*", help="show only decisions that mention all of these words")
    common(p, tier=False)
    p = sub.add_parser("report", help="print a saved decision as a readable Markdown page")
    p.add_argument("path", help="decision record")
    common(p, tier=False)
    p = sub.add_parser("draft", help="start a decision record from audit facts; you fill in the judgement")
    p.add_argument("spec", nargs="?", metavar="ECOSYSTEM:NAME@VERSION", help="the chosen package, if there is one")
    p.add_argument("--repo", metavar="OWNER/REPO", help="the source project to audit and record as well")
    p.add_argument("--feature-id", required=True, help="short-kebab-case name of the need")
    p.add_argument("--decision", choices=DECISIONS, required=True)
    p.add_argument("--depth", choices=("quick", "full"), default="full")
    p.add_argument("--force", action="store_true", help="replace an unfinished draft with the same id")
    common(p)
    p = sub.add_parser("repo-audit", help="audit a GitHub source project")
    p.add_argument("repo", metavar="OWNER/REPO")
    common(p)
    p = sub.add_parser("package-audit", help="audit an exact package version")
    p.add_argument("spec", metavar="ECOSYSTEM:NAME@VERSION")
    p.add_argument("--no-transitive", action="store_true", help="skip the transitive vulnerability scan")
    common(p)
    p = sub.add_parser("package-lookup", help="package-level metadata (no version selected yet)")
    p.add_argument("spec", metavar="ECOSYSTEM:NAME")
    common(p, tier=False)
    p = sub.add_parser("audit-batch", help="audit several candidates from a JSON file")
    p.add_argument("--input", required=True, help="JSON file, or - for stdin")
    common(p)
    p = sub.add_parser("validate-decision", help="validate a decision record against the contract")
    p.add_argument("path", help="JSON file, or - for stdin")
    p.add_argument("--stage", choices=("research", "adoption"), default="adoption",
                   help="research: approvals may be pending; adoption (default): nothing may be pending")
    common(p, tier=False)
    p = sub.add_parser("save-decision", help="validate (research stage), then store the record; invalid -> draft")
    p.add_argument("path", help="JSON file, or - for stdin")
    p.add_argument("--dir", help="override the report directory (default: <git root>/output.report_directory)")
    common(p, tier=False)
    p = sub.add_parser("patch-decision", help="fix a draft or saved record with only the changed fields, then save")
    p.add_argument("path", help="the record or .draft.json in the report directory")
    p.add_argument("patch", help="JSON merge patch (object) or add/remove/replace operations (array); - for stdin")
    common(p, tier=False)
    p = sub.add_parser("approve-decision",
                       help="main session, after the user agreed: record the approval or a gate exception")
    p.add_argument("path", help="saved decision record")
    p.add_argument("--approver", required=True, help="the person who approved")
    p.add_argument("--gate", choices=GATES, help="record an exception for this UNKNOWN gate instead")
    p.add_argument("--rationale")
    p.add_argument("--scope")
    p.add_argument("--expiry", help="ISO 8601 date the exception lapses")
    p.add_argument("--dir", help="override the report directory")
    common(p, tier=False)
    p = sub.add_parser("record-verification",
                       help="main session: store an adoption-time check result for a pending gate")
    p.add_argument("path", help="saved decision record")
    p.add_argument("--gate", choices=GATES, required=True)
    p.add_argument("--result", choices=("PASS", "FAIL"), required=True)
    p.add_argument("--evidence", required=True, help="one short claim: what the check printed")
    p.add_argument("--source-url")
    p.add_argument("--dir", help="override the report directory")
    common(p, tier=False)
    p = sub.add_parser("recheck-decision",
                       help="before adoption: re-audit a record's candidate and report what changed since research")
    p.add_argument("path", help="decision record JSON file, or - for stdin")
    common(p, tier=False)
    p = sub.add_parser("cache-clear", help="delete cached provider responses")
    p.add_argument("--provider")
    common(p, tier=False)
    p = sub.add_parser("doctor", help="runtime, provider reachability, auth state (no secrets)")
    common(p, tier=False)

    args = ap.parse_args(argv)
    if args.offline and args.refresh:
        print("--offline and --refresh are mutually exclusive", file=sys.stderr)
        return EXIT_INPUT
    try:
        policy, policy_path = load_policy(args.policy)
    except (PolicyError, OSError) as exc:
        print(f"policy error: {exc}", file=sys.stderr)
        return EXIT_INPUT
    tier = getattr(args, "tier", None) or policy["security"].get("default_tier", "T1")

    try:
        if args.cmd == "doctor":
            emit(cmd_doctor(policy, policy_path, args), args.format)
            return EXIT_OK
        if args.cmd == "validate-decision":
            rec = read_json(args.path)
            out = validate(_bare(rec) if isinstance(rec, dict) else rec, now_iso(), stage=args.stage)
            out["pending"] = [p["todo"] for p in out["pending"]]
            out.update({"schema_version": SCHEMA_VERSION, "tool_version": TOOL_VERSION,
                        "command": "validate-decision", "path": args.path})
            emit(out, "json" if args.format == "summary" else args.format)
            return EXIT_OK if out["valid"] else EXIT_INVALID_RECORD
        if args.cmd in ("save-decision", "patch-decision", "approve-decision", "record-verification"):
            if args.cmd == "save-decision":
                out, code = cmd_save_decision(policy, read_json(args.path), args.dir)
            elif args.cmd == "patch-decision":
                out, code = cmd_patch_decision(policy, args.path, read_json(args.patch))
            elif args.cmd == "approve-decision":
                out, code = cmd_approve_decision(policy, args)
            else:
                out, code = cmd_record_verification(policy, args)
            emit(out, "json" if args.format == "summary" else args.format)
            return code
        if args.cmd == "decisions":
            days = int(policy["research"].get("recheck_after_days", 90))
            emit(records.list_decisions(report_dir(policy), args.words, now_iso(), days), args.format)
            return EXIT_OK
        if args.cmd == "report":
            rec = read_json(_in_reports(policy, args.path))
            if not isinstance(rec, dict):
                raise IdentityError(f"{args.path} is not a decision record")
            sys.stdout.write(records.report_markdown(rec).rstrip() + "\n")
            return EXIT_OK
        if args.cmd == "cache-clear":
            n = Cache().clear(args.provider)
            emit({"command": "cache-clear", "removed": n, "provider": args.provider}, args.format)
            return EXIT_OK
        http = build_http(policy, args)
        if args.cmd == "draft":
            out, code = cmd_draft(http, policy, args, tier)
            emit(out, args.format)
            return code
        if args.cmd == "find":
            limit = max(1, min(10, args.limit))
            doc = search.find(http, policy, args.need, search.parse_ecosystems(args.ecosystems or ",".join(project_ecosystems())),
                              limit).as_dict()
        elif args.cmd == "check":
            doc = cmd_check(http, policy, args.specs, tier)
        elif args.cmd == "repo-audit":
            doc = audits.repo_audit(http, policy, args.repo, tier).as_dict()
        elif args.cmd == "package-audit":
            doc = audits.package_audit(http, policy, args.spec, tier,
                                       include_transitive=False if args.no_transitive else None).as_dict()
        elif args.cmd == "package-lookup":
            doc = audits.package_lookup(http, policy, args.spec).as_dict()
        elif args.cmd == "recheck-decision":
            doc = recheck.recheck(http, policy, read_json(args.path))
            doc.update({"schema_version": SCHEMA_VERSION, "tool_version": TOOL_VERSION})
            emit(doc, "json" if args.format == "summary" else args.format)
            return EXIT_CHANGED if doc["verdict"] == "STOP_RERUN_RESEARCH" else EXIT_OK
        else:
            doc = cmd_batch(http, policy, args.input, tier)
        doc.setdefault("policy", {"version": policy.get("policy_version"), "path": policy_path})
        emit(doc, args.format)
        return EXIT_OK
    except (IdentityError, json.JSONDecodeError, FileNotFoundError, ValueError) as exc:
        return _fail(args, "invalid_input", str(exc), EXIT_INPUT)
    except Exception as exc:  # noqa: BLE001 - last-resort runtime failure
        return _fail(args, "runtime_failure", repr(exc), EXIT_RUNTIME)


def _fail(args, kind: str, message: str, code: int) -> int:
    """Errors go to stdout in the requested format, so callers never have to scrape stderr."""
    if getattr(args, "format", "json") != "brief":  # brief already is the message; do not say it twice
        print(f"{kind.replace('_', ' ')}: {message}", file=sys.stderr)
    doc = {"schema_version": SCHEMA_VERSION, "tool_version": TOOL_VERSION, "command": getattr(args, "cmd", None),
           "collected_at": now_iso(), "error": {"type": kind, "message": message, "exit_code": code}}
    emit(doc, getattr(args, "format", "json"))
    return code


if __name__ == "__main__":
    for stream in (sys.stdin, sys.stdout):
        if stream:
            stream.reconfigure(encoding="utf-8")  # Windows would use the local code page
    sys.exit(main())
