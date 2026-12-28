"""File cache for provider responses.

Keys hash (provider, method, url, body); the URL carries endpoint, canonical
subject, version and query parameters. Request headers (and so credentials)
are never part of the key or the stored entry.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import time
from pathlib import Path


KEPT_HEADERS = ("link",)


def default_cache_dir() -> Path:
    env = os.environ.get("REUSE_INTEL_CACHE_DIR")
    if env:
        return Path(env)
    base = os.environ.get("XDG_CACHE_HOME") or os.path.join(os.path.expanduser("~"), ".cache")
    return Path(base) / "reuse-intel"


def cache_key(provider: str, method: str, url: str, body: bytes | None) -> str:
    material = json.dumps([provider, method, url, (body or b"").decode("utf-8", "replace")])
    return hashlib.sha256(material.encode()).hexdigest()


class Cache:
    def __init__(self, root: Path | None = None, clock=time.time):
        self.root = Path(root) if root else default_cache_dir()
        self.clock = clock

    def _path(self, provider: str, key: str) -> Path:
        safe = "".join(c for c in provider if c.isalnum() or c in "-_") or "x"
        return self.root / safe / f"{key}.json"

    def get(self, provider: str, key: str) -> dict | None:
        """Return the stored entry plus ``age_hours``; ``None`` if absent/corrupt."""
        path = self._path(provider, key)
        try:
            entry = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        entry["age_hours"] = (self.clock() - entry.get("stored_epoch", 0)) / 3600.0
        return entry

    def put(self, provider: str, key: str, url: str, status: int, body: bytes, fetched_at: str,
            headers: dict | None = None) -> None:
        path = self._path(provider, key)
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            entry = {
                "url": url,
                "status": status,
                "fetched_at": fetched_at,
                "stored_epoch": self.clock(),
                "body": body.decode("utf-8", "replace"),
                # only non-sensitive pagination headers; never request headers or credentials
                "headers": {k: v for k, v in (headers or {}).items() if k in KEPT_HEADERS},
            }
            fd, tmp = tempfile.mkstemp(dir=path.parent, suffix=".tmp")
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(entry, fh)
            os.replace(tmp, path)
        except OSError:
            pass  # cache is best-effort; never fail a command on cache I/O

    def clear(self, provider: str | None = None) -> int:
        count = 0
        dirs = [self.root / provider] if provider else ([p for p in self.root.iterdir() if p.is_dir()] if self.root.exists() else [])
        for d in dirs:
            if not d.exists():
                continue
            for f in d.glob("*.json"):
                f.unlink(missing_ok=True)
                count += 1
        return count
