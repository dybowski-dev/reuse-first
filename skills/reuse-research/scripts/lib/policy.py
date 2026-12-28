"""Load reuse-policy.yaml (PyYAML when importable, else a strict subset parser)."""

from __future__ import annotations

import copy
import os
from pathlib import Path

SKILL_DIR = Path(__file__).resolve().parents[2]

DEFAULTS: dict = {
    "policy_version": "1.0",
    "research": {
        "shortlist_limit": 5, "deep_inspection_limit": 3, "recheck_after_days": 90,
        "star_bands": {"low": 200, "established": 1000},
        "maturity_days": {"new_project": 90, "established_project": 365, "stale_activity_warning": 365},
        "single_author_share_warning": 0.8,
    },
    "security": {
        "default_tier": "T1", "unknown_tier_escalation": True,
        "require_exact_version_vulnerability_scan": True, "block_active_exploitation": True,
        "block_unremediated_critical_relevant_vulnerability": True, "require_artifact_provenance_for_t3": True,
        "baseline_checks_for_popular_repositories": True, "scorecard_low_check_threshold": 3,
        "scorecard_stale_days": 30, "osv_detail_fetch_limit": 60, "transitive_vulnerability_scan": True,
    },
    "cache": {
        "repository_metadata_ttl_hours": 24, "releases_ttl_hours": 12, "scorecard_ttl_hours": 168,
        "package_metadata_ttl_hours": 12, "vulnerability_ttl_hours": 1, "kev_catalog_ttl_hours": 24,
        "kev_max_staleness_hours": 72, "provenance_ttl_hours": 24,
    },
    "network": {"timeout_seconds": 20, "retries": 3, "max_rate_limit_wait_seconds": 30, "batch_concurrency": 3},
    "output": {"schema_version": "1.1.0", "persist_external_decisions": True,
               "report_directory": "auto"},
}


class PolicyError(ValueError):
    pass


def _scalar(text: str):
    t = text.strip()
    if t.startswith(("'", '"')):
        if len(t) < 2 or t[-1] != t[0]:
            raise PolicyError(f"unterminated string: {text!r}")
        return t[1:-1]
    low = t.lower()
    if low in ("true", "yes", "on"):
        return True
    if low in ("false", "no", "off"):
        return False
    if low in ("null", "~", ""):
        return None
    try:
        return int(t)
    except ValueError:
        pass
    try:
        return float(t)
    except ValueError:
        return t


def parse_subset(text: str) -> dict:
    """Nested ``key: value`` mappings with 2-space indents, comments, scalars. No lists."""
    root: dict = {}
    stack: list[tuple[int, dict]] = [(-1, root)]
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.split(" #", 1)[0].rstrip() if not raw.lstrip().startswith("#") else ""
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(" "))
        body = line.strip()
        if body.startswith("- ") or ":" not in body:
            raise PolicyError(f"line {lineno}: unsupported YAML (install PyYAML for full syntax)")
        key, _, value = body.partition(":")
        while stack and indent <= stack[-1][0]:
            stack.pop()
        if not stack:
            raise PolicyError(f"line {lineno}: bad indentation")
        parent = stack[-1][1]
        if value.strip() == "":
            child: dict = {}
            parent[key.strip()] = child
            stack.append((indent, child))
        else:
            parent[key.strip()] = _scalar(value)
    return root


def _load_text(text: str) -> dict:
    try:
        import yaml  # type: ignore

        data = yaml.safe_load(text)
    except ImportError:
        data = parse_subset(text)
    if not isinstance(data, dict):
        raise PolicyError("policy root must be a mapping")
    return data


def _merge(base: dict, override: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _merge(out[k], v)
        else:
            out[k] = v
    return out


def project_root(start: str | Path | None = None) -> Path | None:
    """Nearest ancestor holding .git (dir or worktree file). Pure path walk: never runs git."""
    cur = Path(start or Path.cwd()).resolve()
    for d in (cur, *cur.parents):
        if (d / ".git").exists():
            return d
    return None


_project_root = project_root


def report_dir(policy: dict, directory: str | None = None) -> str:
    """Where decisions live. "auto" keeps using .claude/reuse-decisions where a project already has it, and otherwise
    uses .reuse-decisions, a folder every agent can share."""
    if directory:
        return directory
    root = str(project_root() or os.getcwd())
    name = policy["output"].get("report_directory") or "auto"
    if name == "auto":
        old = os.path.join(root, ".claude", "reuse-decisions")
        return old if os.path.isdir(old) else os.path.join(root, ".reuse-decisions")
    return os.path.join(root, name)


def candidate_paths(explicit: str | None) -> list[Path]:
    paths: list[Path] = []
    if explicit:
        return [Path(explicit)]
    if os.environ.get("REUSE_POLICY"):
        return [Path(os.environ["REUSE_POLICY"])]
    root = _project_root()
    if root:
        paths.append(root / ".claude" / "config" / "reuse-policy.yaml")
    paths.append(Path(os.path.expanduser("~")) / ".claude" / "config" / "reuse-policy.yaml")
    paths.append(SKILL_DIR / "config" / "reuse-policy.yaml")
    return paths


def load_policy(explicit: str | None = None) -> tuple[dict, str | None]:
    """Return (policy, path_used). Missing explicit path is an error; others fall through."""
    for path in candidate_paths(explicit):
        if path.is_file():
            return _merge(DEFAULTS, _load_text(path.read_text(encoding="utf-8"))), str(path)
        if explicit or os.environ.get("REUSE_POLICY"):
            raise PolicyError(f"policy file not found: {path}")
    return copy.deepcopy(DEFAULTS), None
