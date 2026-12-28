import json
import os
import sys
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[1] / "skills" / "reuse-research" / "scripts"
sys.path.insert(0, str(SCRIPTS))

from lib.cache import Cache  # noqa: E402
from lib.http import Http  # noqa: E402
from lib.policy import load_policy  # noqa: E402



def bare_env(**extra):
    """An environment with nothing of the user's in it, except what Python itself needs on Windows."""
    keep = {k: os.environ[k] for k in ("SYSTEMROOT", "PATH", "TEMP", "USERPROFILE") if k in os.environ}
    env = keep if sys.platform == "win32" else {"PATH": "/usr/bin:/bin"}
    if "HOME" in extra:
        env["USERPROFILE"] = extra["HOME"]
    return {**env, **extra}


NOW_EPOCH = 1_800_000_000  # fixed clock for cache ages


class FakeTransport:
    """Routes (method, url-prefix) to canned responses. Unrouted requests fail the test: no network."""

    def __init__(self):
        self.routes: list[tuple[str, str, list]] = []
        self.calls: list[tuple[str, str, dict, bytes | None]] = []

    def add(self, url_prefix: str, *responses, method: str = "GET"):
        """Each response: (status, body) or (status, body, headers) or an Exception instance."""
        self.routes.append((method, url_prefix, list(responses)))
        return self

    def json(self, url_prefix: str, data, status: int = 200, method: str = "GET", headers=None):
        return self.add(url_prefix, (status, data, headers or {}), method=method)

    def __call__(self, method, url, headers, body, timeout):
        self.calls.append((method, url, dict(headers), body))
        best = None
        for route in self.routes:
            m, prefix, _ = route
            if m == method and url.startswith(prefix) and (best is None or len(prefix) > len(best[1])):
                best = route
        if best is None:
            raise AssertionError(f"unrouted request {method} {url}")
        queue = best[2]
        resp = queue[0] if len(queue) == 1 else queue.pop(0)
        if isinstance(resp, Exception):
            raise resp
        status, data, *rest = resp
        hdrs = rest[0] if rest else {}
        raw = data if isinstance(data, bytes) else (b"" if data is None else json.dumps(data).encode())
        return status, {k.lower(): v for k, v in hdrs.items()}, raw

    def urls(self):
        return [c[1] for c in self.calls]


@pytest.fixture
def policy():
    p, _ = load_policy(str(SCRIPTS.parent / "config" / "reuse-policy.yaml"))
    return p


@pytest.fixture
def transport():
    return FakeTransport()


@pytest.fixture
def make_http(tmp_path, transport):
    def _make(mode="normal", clock=lambda: NOW_EPOCH, **kw):
        cache = Cache(tmp_path / "cache", clock=clock)
        return Http(cache, mode=mode, transport=transport, sleep=lambda s: None, rand=lambda: 0.5, clock=clock,
                    **kw)
    return _make


@pytest.fixture(autouse=True)
def _no_token(monkeypatch):
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("REUSE_INTEL_GITHUB_TOKEN", raising=False)
    # The developer's own ~/.claude/config/reuse-policy.yaml must not change what the tests see.
    monkeypatch.setenv("REUSE_POLICY", str(SCRIPTS.parent / "config" / "reuse-policy.yaml"))


# Replay fixtures shared with test_recheck.py (defined next to the recorded-response harness).
from test_audits import replay, run  # noqa: E402, F401
