"""Read-only HTTP client: timeouts, retries with backoff + jitter, Retry-After,
GitHub rate-limit headers, caching, offline mode, stale fallback.

Only GET and (query-only) POST are issued. The transport is injectable so tests
never touch the network.
"""

from __future__ import annotations

import json
import random
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any

from .cache import Cache, cache_key
from .model import TOOL_VERSION, ProviderStatus, now_iso

# crates.io refuses clients that do not say who they are. This names the project, never the user.
USER_AGENT = f"reuse-first/{TOOL_VERSION} (+https://github.com/dybowski-dev/reuse-first)"
MAX_BODY = 32 * 1024 * 1024  # the largest real answer (npm packuments of old packages) is well below this
TRANSIENT = {429, 500, 502, 503, 504}


class ProviderError(Exception):
    def __init__(self, message: str, http_status: int | None = None):
        super().__init__(message)
        self.http_status = http_status


class RateLimited(ProviderError):
    pass


class Offline(ProviderError):
    pass


@dataclass
class Response:
    url: str
    status: int
    data: Any  # parsed JSON, or None for 404 / non-JSON
    headers: dict
    from_cache: bool
    stale: bool
    fetched_at: str

    @property
    def found(self) -> bool:
        return self.status != 404


class _HttpsOnlyRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.lower().startswith("https://"):
            raise urllib.error.URLError(f"refusing non-https redirect to {newurl[:80]}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_OPENER = urllib.request.build_opener(_HttpsOnlyRedirects)


def _read(resp) -> bytes:
    raw = resp.read(MAX_BODY + 1)
    if len(raw) > MAX_BODY:
        raise ValueError("response is larger than 32 MB")
    return raw


def urllib_transport(method: str, url: str, headers: dict, body: bytes | None, timeout: float):
    if not url.lower().startswith("https://"):
        raise ValueError(f"only https URLs are fetched, got {url[:80]}")
    req = urllib.request.Request(url, data=body, method=method, headers=headers)
    try:
        with _OPENER.open(req, timeout=timeout) as resp:  # nosemgrep - https-only, checked above
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, _read(resp)
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in (exc.headers or {}).items()}, exc.read() or b""


class Http:
    def __init__(self, cache: Cache | None = None, mode: str = "normal", transport=None,
                 timeout: float = 20.0, retries: int = 3, max_wait: float = 30.0,
                 sleep=time.sleep, rand=random.random, clock=time.time):
        if mode not in ("normal", "offline", "refresh"):
            raise ValueError(mode)
        self.cache = cache or Cache()
        self.mode = mode
        self.transport = transport or urllib_transport
        self.timeout = timeout
        self.retries = retries
        self.max_wait = max_wait
        self.sleep = sleep
        self.rand = rand
        self.clock = clock

    # -- public -----------------------------------------------------------
    def get(self, provider: ProviderStatus, endpoint: str, url: str, ttl_hours: float,
            headers: dict | None = None, parse_json: bool = True) -> Response:
        return self._request(provider, endpoint, "GET", url, None, ttl_hours, headers or {}, parse_json)

    def post_json(self, provider: ProviderStatus, endpoint: str, url: str, payload: dict,
                  ttl_hours: float, headers: dict | None = None) -> Response:
        body = json.dumps(payload, sort_keys=True).encode()
        hdrs = {"Content-Type": "application/json", **(headers or {})}
        return self._request(provider, endpoint, "POST", url, body, ttl_hours, hdrs, True)

    # -- internals --------------------------------------------------------
    def _from_entry(self, entry: dict, stale: bool, parse_json: bool) -> Response:
        raw = entry["body"].encode()
        data = _parse(raw) if parse_json and entry["status"] != 404 else (None if entry["status"] == 404 else raw)
        return Response(entry["url"], entry["status"], data, entry.get("headers", {}), True, stale,
                        entry["fetched_at"])

    def _request(self, provider, endpoint, method, url, body, ttl_hours, headers, parse_json) -> Response:
        key = cache_key(provider.name, method, url, body)
        entry = self.cache.get(provider.name, key) if self.mode != "refresh" else None
        if entry and entry["age_hours"] <= ttl_hours:
            resp = self._from_entry(entry, False, parse_json)
            provider.record(endpoint, True, from_cache=True, http_status=resp.status, fetched_at=resp.fetched_at)
            return resp
        if self.mode == "offline":
            if entry:
                resp = self._from_entry(entry, True, parse_json)
                provider.record(endpoint, True, from_cache=True, stale=True, http_status=resp.status,
                                fetched_at=resp.fetched_at)
                return resp
            provider.record(endpoint, False, error="offline mode and not cached")
            raise Offline(f"{url}: offline mode and not cached")

        hdrs = {"User-Agent": USER_AGENT, "Accept": "application/json", **headers}
        try:
            status, rheaders, raw = self._send(method, url, hdrs, body)
        except ProviderError as exc:
            stale = self.cache.get(provider.name, key)
            if stale:
                resp = self._from_entry(stale, True, parse_json)
                provider.record(endpoint, True, from_cache=True, stale=True, http_status=resp.status,
                                fetched_at=resp.fetched_at, error=f"live fetch failed ({exc}); served stale cache")
                return resp
            provider.record(endpoint, False, http_status=exc.http_status, error=str(exc))
            raise

        fetched_at = now_iso()
        if status == 404:
            self.cache.put(provider.name, key, url, 404, b"", fetched_at)
            provider.record(endpoint, True, http_status=404, fetched_at=fetched_at)
            return Response(url, 404, None, rheaders, False, False, fetched_at)
        if status >= 400:
            msg = f"HTTP {status}"
            provider.record(endpoint, False, http_status=status, error=msg)
            raise ProviderError(f"{url}: {msg}", status)
        data = raw
        if parse_json:
            try:
                data = _parse(raw)
            except ValueError as exc:
                provider.record(endpoint, False, http_status=status, error="malformed JSON")
                raise ProviderError(f"{url}: malformed JSON", status) from exc
        self.cache.put(provider.name, key, url, status, raw, fetched_at, rheaders)
        provider.record(endpoint, True, http_status=status, fetched_at=fetched_at)
        return Response(url, status, data, rheaders, False, False, fetched_at)

    def _send(self, method, url, headers, body):
        last_error: ProviderError | None = None
        for attempt in range(self.retries + 1):
            try:
                status, rheaders, raw = self.transport(method, url, headers, body, self.timeout)
            except ValueError as exc:  # refused URL (non-https): not retryable
                raise ProviderError(f"{url}: {exc}") from exc
            except (urllib.error.URLError, TimeoutError, ConnectionError, OSError) as exc:
                last_error = ProviderError(f"{url}: network error: {exc.__class__.__name__}")
                if attempt < self.retries:
                    self.sleep(self._backoff(attempt))
                    continue
                raise last_error from exc

            wait = self._rate_limit_wait(status, rheaders)
            if wait is not None:
                if wait > self.max_wait or attempt >= self.retries:
                    raise RateLimited(f"{url}: rate limited (retry after {int(wait)}s)", status)
                self.sleep(wait)
                continue
            if status in TRANSIENT:
                last_error = ProviderError(f"{url}: HTTP {status}", status)
                if attempt < self.retries:
                    self.sleep(self._backoff(attempt))
                    continue
                raise last_error
            return status, rheaders, raw
        raise last_error or ProviderError(f"{url}: exhausted retries")

    def _backoff(self, attempt: int) -> float:
        return min(20.0, (2 ** attempt) * (0.5 + self.rand()))

    def _rate_limit_wait(self, status: int, headers: dict) -> float | None:
        if status not in (403, 429):
            return None
        retry_after = headers.get("retry-after")
        if retry_after:
            try:
                return max(0.0, float(retry_after))
            except ValueError:
                return self.max_wait + 1  # HTTP-date form: treat as "too long"
        if headers.get("x-ratelimit-remaining") == "0":
            try:
                return max(0.0, float(headers.get("x-ratelimit-reset", "0")) - self.clock())
            except ValueError:
                return self.max_wait + 1
        if status == 429:
            return min(self.max_wait, 5.0)
        return None  # plain 403: permission problem, not a rate limit


def _parse(raw: bytes):
    if not raw:
        return None
    return json.loads(raw.decode("utf-8"))
