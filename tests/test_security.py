"""Security regressions, driven through the MCP client like a real caller."""

import httpx
import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError

import vrx_mcp.client as client_mod
from vrx_mcp.config import get_config, reset_config_cache
from vrx_mcp.errors import ConfigError
from vrx_mcp.server import build_server

_BASE = "https://x.vicarius.cloud/vicarius-external-data-api"


@pytest.fixture
def api(monkeypatch):
    """Point the shared client at a fake API; returns (requests seen, set_response)."""
    monkeypatch.setenv("VRX_API_KEY", "dummy")
    monkeypatch.setenv("VRX_BASE_URL", _BASE)
    monkeypatch.setenv("VRX_READ_ONLY", "false")
    reset_config_cache()
    seen: list[httpx.Request] = []
    reply = {"response": httpx.Response(200, json={})}

    def handler(request):
        seen.append(request)
        return reply["response"]

    client = client_mod.VrxClient(config=get_config(), transport=httpx.MockTransport(handler))
    monkeypatch.setattr(client_mod, "_client", client)
    yield seen, lambda response: reply.update(response=response)
    reset_config_cache()


@pytest.mark.parametrize("read_only", ["true", "false"])
@pytest.mark.parametrize(
    "path",
    [
        "https://other.example/x",
        "http://other.example/x",
        ".other.example/x",
        "@other.example/x",
        "",
        "/../../other",
        "/%2e%2e/other",
        "/endpoint/../../other",
        "/..;/..;/other",
        "/..;a=b/other",
        "/%2e%2e;/other",
        "/..%3b/other",
        "/%252e%252e/other",
        "/%25252e%25252e%25252fother",
        "/..%3Fx/other",
        "/%2e;x/other",
        "/a%" + "25" * 20 + "2e",
    ],
)
async def test_request_tool_cannot_leave_the_api(monkeypatch, api, path, read_only):
    seen, _ = api
    monkeypatch.setenv("VRX_READ_ONLY", read_only)
    reset_config_cache()
    async with Client(build_server()) as mcp:
        with pytest.raises(ToolError):
            await mcp.call_tool("vrx_request", {"method": "GET", "path": path})
    assert [str(r.url) for r in seen] == []


async def test_request_tool_still_reaches_the_api(api):
    seen, _ = api
    async with Client(build_server()) as mcp:
        await mcp.call_tool(
            "vrx_request", {"method": "GET", "path": "/endpoint/a..b", "query": {"q": "n=='../x'"}}
        )
    assert seen[0].url.path == "/vicarius-external-data-api/endpoint/a..b"
    assert seen[0].url.params["q"] == "n=='../x'"


@pytest.mark.parametrize(
    "path", ["/a/50%25", "/a/x;v=1", "/a/..x;y", "/a/b%2Fc", "/a/100%", "/a/;x"]
)
async def test_request_tool_accepts_percent_and_semicolon_in_ids(api, path):
    seen, _ = api
    async with Client(build_server()) as mcp:
        await mcp.call_tool("vrx_request", {"method": "GET", "path": path})
    assert len(seen) == 1


async def test_double_slash_path_stays_on_the_api(api):
    seen, _ = api
    async with Client(build_server()) as mcp:
        await mcp.call_tool("vrx_request", {"method": "GET", "path": "//other.example/x"})
    assert str(seen[0].url).startswith(_BASE + "/")


@pytest.mark.parametrize("value", ["enabled", "y", "ture"])
def test_unrecognised_read_only_value_fails_at_startup(monkeypatch, api, value):
    monkeypatch.setenv("VRX_READ_ONLY", value)
    reset_config_cache()
    with pytest.raises(ConfigError, match="VRX_READ_ONLY"):
        build_server()


@pytest.mark.parametrize(
    ("value", "expected"),
    [("on", True), ("Yes", True), ("1", True), ("off", False), ("No", False), ("0", False)],
)
def test_recognised_read_only_values(monkeypatch, api, value, expected):
    monkeypatch.setenv("VRX_READ_ONLY", value)
    reset_config_cache()
    assert get_config().read_only is expected


_RECORD = {
    "endpointName": "HOST01",
    "organization": {"organizationId": 1, "organizationSecretKey": "leak-me"},
    "rows": [{"organization.organizationSecretKey": "leak-me"}],
}


async def test_organization_secret_is_redacted_in_results(api):
    _, respond = api
    respond(httpx.Response(200, json={"serverResponseObject": [_RECORD]}))
    async with Client(build_server()) as mcp:
        result = await mcp.call_tool("endpoint_vulnerability_filter", {})
    assert "leak-me" not in str(result)
    assert "HOST01" in str(result)


@pytest.mark.parametrize("body", [_RECORD, {"message": _RECORD}, [_RECORD]])
async def test_organization_secret_is_redacted_in_errors(api, body):
    _, respond = api
    respond(httpx.Response(400, json=body))
    async with Client(build_server()) as mcp:
        with pytest.raises(ToolError) as ei:
            await mcp.call_tool("endpoint_vulnerability_filter", {})
    assert "leak-me" not in str(ei.value)
    assert "HOST01" in str(ei.value)


@pytest.mark.parametrize("bad", ["\n", "\r", "\t", "\x7f"])
def test_control_character_in_key_fails_at_startup_without_echo(monkeypatch, api, bad):
    monkeypatch.setenv("VRX_API_KEY", f"dummy{bad}rest")
    reset_config_cache()
    with pytest.raises(ConfigError) as ei:
        build_server()
    assert "dummy" not in str(ei.value) and "rest" not in str(ei.value)
