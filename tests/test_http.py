
import pytest
from conftest import NOW_EPOCH
from lib.cache import Cache
from lib.http import Http, Offline, ProviderError, RateLimited
from lib.model import ProviderStatus

URL = "https://api.example.test/thing"


def st():
    return ProviderStatus("p")


def test_ok_then_served_from_cache(make_http, transport):
    transport.json(URL, {"a": 1})
    http = make_http()
    s = st()
    r1 = http.get(s, "e", URL, 1)
    r2 = http.get(s, "e", URL, 1)
    assert r1.data == {"a": 1} and not r1.from_cache
    assert r2.data == {"a": 1} and r2.from_cache and not r2.stale
    assert len(transport.calls) == 1
    assert s.as_dict()["status"] == "ok"


def test_404_is_an_answer_not_a_failure(make_http, transport):
    transport.json(URL, {"message": "Not Found"}, status=404)
    s = st()
    r = make_http().get(s, "e", URL, 1)
    assert r.status == 404 and not r.found and r.data is None
    assert s.as_dict()["status"] == "ok"


def test_plain_403_is_permission_error_without_retry(make_http, transport):
    transport.json(URL, {"message": "forbidden"}, status=403)
    s = st()
    with pytest.raises(ProviderError) as e:
        make_http().get(s, "e", URL, 1)
    assert e.value.http_status == 403
    assert len(transport.calls) == 1
    assert s.as_dict()["status"] == "unavailable"


def test_429_retry_after_then_success(make_http, transport, tmp_path):
    slept = []
    transport.add(URL, (429, {}, {"Retry-After": "2"}), (200, {"ok": True}))
    http = Http(Cache(tmp_path / "c", clock=lambda: NOW_EPOCH), transport=transport, sleep=slept.append,
                rand=lambda: 0.5, clock=lambda: NOW_EPOCH)
    assert http.get(st(), "e", URL, 1).data == {"ok": True}
    assert slept == [2.0]


def test_github_rate_limit_reset_too_far_fails_fast(make_http, transport):
    transport.add(URL, (403, {"message": "rate limit"}, {"x-ratelimit-remaining": "0",
                                                         "x-ratelimit-reset": str(NOW_EPOCH + 3600)}))
    with pytest.raises(RateLimited):
        make_http().get(st(), "e", URL, 1)
    assert len(transport.calls) == 1


def test_5xx_retried_with_backoff_then_success(transport, tmp_path):
    slept = []
    transport.add(URL, (503, b""), (502, b""), (200, {"ok": 1}))
    http = Http(Cache(tmp_path / "c"), transport=transport, sleep=slept.append, rand=lambda: 0.5)
    assert http.get(st(), "e", URL, 1).data == {"ok": 1}
    assert slept == [1.0, 2.0]  # 2**n * (0.5 + 0.5)


def test_5xx_exhausted_raises(make_http, transport):
    transport.add(URL, (500, b""))
    with pytest.raises(ProviderError):
        make_http(retries=2).get(st(), "e", URL, 1)
    assert len(transport.calls) == 3


def test_timeout_retried_then_error(make_http, transport):
    transport.add(URL, TimeoutError("t"))
    with pytest.raises(ProviderError, match="network error"):
        make_http(retries=1).get(st(), "e", URL, 1)


def test_malformed_json(make_http, transport):
    transport.add(URL, (200, b"{not json"))
    s = st()
    with pytest.raises(ProviderError, match="malformed JSON"):
        make_http().get(s, "e", URL, 1)
    assert s.as_dict()["status"] == "unavailable"


def test_stale_cache_served_when_live_fails(tmp_path, transport):
    t = [NOW_EPOCH]
    transport.add(URL, (200, {"v": "old"}), (500, b""))
    http = Http(Cache(tmp_path / "c", clock=lambda: t[0]), transport=transport, sleep=lambda s: None,
                retries=0, clock=lambda: t[0])
    http.get(st(), "e", URL, 1)
    t[0] += 2 * 3600  # past the 1 h TTL
    s = st()
    r = http.get(s, "e", URL, 1)
    assert r.data == {"v": "old"} and r.stale and r.from_cache
    d = s.as_dict()
    assert d["stale"] is True and d["errors"]


def test_offline_mode(tmp_path, transport):
    cache = Cache(tmp_path / "c")
    online = Http(cache, transport=transport.json(URL, {"x": 1}), sleep=lambda s: None)
    online.get(st(), "e", URL, 0.0)
    offline = Http(cache, mode="offline", transport=transport)
    r = offline.get(st(), "e", URL, 0.0)  # TTL 0 => stale but served
    assert r.stale and r.data == {"x": 1}
    with pytest.raises(Offline):
        offline.get(st(), "e", URL + "/other", 1)
    assert len(transport.calls) == 1


def test_credentials_never_cached(tmp_path, transport):
    transport.json(URL, {"x": 1}, headers={"Link": "<u?page=2>; rel=\"last\"", "Set-Cookie": "s=1"})
    http = Http(Cache(tmp_path / "c"), transport=transport)
    http.get(st(), "e", URL, 1, {"Authorization": "Bearer SECRET-TOKEN"})
    blob = "".join(p.read_text() for p in (tmp_path / "c").rglob("*.json"))
    assert "SECRET-TOKEN" not in blob and "Set-Cookie" not in blob and "s=1" not in blob
    assert "rel=\\\"last\\\"" in blob  # pagination header kept


def test_cache_key_includes_body(make_http, transport):
    transport.add(URL, (200, {"n": 1}), (200, {"n": 2}), method="POST")
    http = make_http()
    a = http.post_json(st(), "e", URL, {"q": 1}, 1)
    b = http.post_json(st(), "e", URL, {"q": 2}, 1)
    assert a.data != b.data


def test_transport_refuses_non_https():
    import pytest

    from lib.http import urllib_transport

    for url in ("file:///etc/passwd", "http://example.invalid/x", "ftp://example.invalid/"):
        with pytest.raises(ValueError):
            urllib_transport("GET", url, {}, None, 1)
