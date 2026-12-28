"""Opt-in live smoke tests against the real providers. Skipped unless REUSE_INTEL_LIVE=1.

    REUSE_INTEL_LIVE=1 pytest -q tests/test_live_smoke.py

They assert only stable facts (identities, schema, an old vulnerable version staying vulnerable), so provider data
drift does not make them flaky. Unit coverage never depends on these.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(os.environ.get("REUSE_INTEL_LIVE") != "1", reason="live smoke: set REUSE_INTEL_LIVE=1")
CLI = Path(__file__).resolve().parents[1] / "skills/reuse-research/scripts/reuse_intel.py"


def run(tmp_path, *args):
    env = {**os.environ, "REUSE_INTEL_CACHE_DIR": str(tmp_path / "cache")}
    p = subprocess.run([sys.executable, "-I", str(CLI), "--refresh", *args, "--format", "json"], capture_output=True, text=True,
                       env=env, timeout=180)
    assert p.returncode == 0, p.stderr[-500:]
    return json.loads(p.stdout)


def test_live_doctor(tmp_path):
    doc = run(tmp_path, "doctor")
    assert doc["schema_version"] == "1.1.0"


def test_live_repo_audit(tmp_path):
    doc = run(tmp_path, "repo-audit", "psf/requests")
    assert doc["schema_version"] == "1.1.0"
    facts = json.dumps(doc).lower()
    assert "psf/requests" in facts and "apache-2.0" in facts


def test_live_old_vulnerable_package_stays_vulnerable(tmp_path):
    doc = run(tmp_path, "package-audit", "pypi:requests@2.19.0", "--no-transitive")
    codes = {f.get("code") for f in doc.get("findings", [])}
    assert "KNOWN_VULNERABILITY" in codes, codes
