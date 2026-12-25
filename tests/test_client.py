import os

import httpx
import pytest

from vrx_mcp.client import VrxClient, _parse_retry_after
from vrx_mcp.config import Config
from vrx_mcp.errors import VrxAPIError


def _config(**over):
    base = dict(
        api_key=os.environ.get("VRX_API_KEY", "dummy"),
        base_url="https://x.vicarius.cloud/vicarius-external-data-api",
        auth_header="vicarius-token",
        read_only=False,
        timeout=5.0,
        log_level="INFO",
        http_host="127.0.0.1",
        http_port=8765,
    )
    base.update(over)
    return Config(**base)


def _client(handler, **over):
    return VrxClient(config=_config(**over), transport=httpx.MockTransport(handler))


async def test_get_returns_json_and_sends_auth_header():
    seen = {}

    def handler(request):
        seen["auth"] = request.headers.get("vicarius-token")
        seen["url"] = str(request.url)
        return httpx.Response(200, json={"ok": True})

    async with _client(handler) as c:
        data = await c.request("GET", "/endpoint/search", params={"from": 0, "size": 10})
    assert data == {"ok": True}
    assert seen["auth"] == os.environ.get("VRX_API_KEY", "dummy")
    assert "from=0" in seen["url"] and "size=10" in seen["url"]


async def test_custom_auth_header_name():
    seen = {}

    def handler(request):
        seen["hdr"] = request.headers.get("authorization")
        return httpx.Response(200, json={})

    async with _client(handler, auth_header="authorization") as c:
        await c.request("GET", "/x")
    assert seen["hdr"] == os.environ.get("VRX_API_KEY", "dummy")


async def test_http_error_raises():
    def handler(request):
        return httpx.Response(403, json={"message": "forbidden"})

    async with _client(handler) as c:
        with pytest.raises(VrxAPIError) as ei:
            await c.request("GET", "/x")
    assert ei.value.status_code == 403
    assert "forbidden" in str(ei.value)


async def test_redirect_returns_location_without_following_it():
    hosts = []

    def handler(request):
        hosts.append(request.url.host)
        return httpx.Response(302, headers={"Location": "https://files.example.com/a.png"})

    async with _client(handler) as c:
        data = await c.request("GET", "/organizationScanInput/redirect")
    assert data == {"status": 302, "location": "https://files.example.com/a.png"}
    assert hosts == ["x.vicarius.cloud"]


async def test_retries_then_succeeds_on_429():
    calls = {"n": 0}

    def handler(request):
        calls["n"] += 1
        if calls["n"] == 1:
            return httpx.Response(429, headers={"X-Rate-Limit-Retry-After-Seconds": "0"})
        return httpx.Response(200, json={"ok": 1})

    async with _client(handler) as c:
        data = await c.request("GET", "/x")
    assert data == {"ok": 1}
    assert calls["n"] == 2


@pytest.mark.parametrize(
    ("method", "read", "failure", "sends"),
    [
        ("POST", False, httpx.ReadTimeout(""), 1),
        ("PUT", False, httpx.ReadError("reset"), 1),
        ("DELETE", False, 503, 1),
        ("PUT", False, 500, 1),
        ("PUT", False, httpx.ConnectError("refused"), 3),
        ("POST", False, httpx.ConnectTimeout(""), 3),
        ("POST", False, 429, 3),
        ("POST", True, httpx.ReadTimeout(""), 3),
        ("POST", True, 503, 3),
        ("get", False, httpx.ReadTimeout(""), 3),
        ("GET", False, 503, 3),
    ],
)
async def test_write_is_not_resent_when_it_may_have_been_applied(
    monkeypatch, method, read, failure, sends
):
    monkeypatch.setattr("vrx_mcp.client.random.uniform", lambda a, b: 0)
    calls = []

    def handler(request):
        calls.append(request.method)
        if isinstance(failure, Exception):
            raise failure
        return httpx.Response(failure, json={"message": "failed"})

    async with _client(handler) as c:
        with pytest.raises(VrxAPIError) as ei:
            await c.request(method, "/x", read=read)
    assert len(calls) == sends
    assert ("may have been applied" in str(ei.value)) == (sends == 1)
    if isinstance(failure, Exception):
        assert type(failure).__name__ in str(ei.value)


async def test_post_sends_json_body():
    seen = {}

    def handler(request):
        seen["body"] = request.content
        seen["method"] = request.method
        return httpx.Response(200, json={})

    async with _client(handler) as c:
        await c.request("POST", "/vulnerability/search", json={"q": "a==b"})
    assert seen["method"] == "POST"
    assert b"a==b" in seen["body"]


def test_parse_retry_after_prefers_ratelimit_header():
    headers = httpx.Headers({"X-Rate-Limit-Retry-After-Seconds": "12", "Retry-After": "99"})
    assert _parse_retry_after(headers) == 12.0


def test_parse_retry_after_falls_back_to_standard():
    assert _parse_retry_after(httpx.Headers({"Retry-After": "7"})) == 7.0


def test_parse_retry_after_none_when_absent():
    assert _parse_retry_after(httpx.Headers({})) is None
