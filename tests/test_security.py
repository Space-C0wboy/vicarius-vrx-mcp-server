"""Security regressions, driven through the MCP client like a real caller."""

import json
import time

import httpx
import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError

import vrx_mcp.client as client_mod
from vrx_mcp.config import get_config, reset_config_cache
from vrx_mcp.errors import ConfigError
from vrx_mcp.redact import redact, refuse_secret_field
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


@pytest.mark.parametrize(
    "value, sent",
    [
        (
            [{"objectName": "A", "b": True, "c": None}],
            ['[{"objectName": "A", "b": true, "c": null}]'],
        ),
        ('[{"objectName": "A"}]', ['[{"objectName": "A"}]']),
        ({"objectName": "A"}, ['{"objectName": "A"}']),
        ([], ["[]"]),
    ],
)
async def test_objects_in_a_query_are_sent_as_json(api, value, sent):
    seen, _ = api
    query = {"searchQuerys": value, "ids": [1, 2], "none": []}
    async with Client(build_server()) as mcp:
        await mcp.call_tool("vulnerability_count", {"q": "", "searchQuerys": value})
        await mcp.call_tool("vrx_request", {"method": "GET", "path": "/x", "query": query})
    assert [r.url.params.get_list("searchQuerys") for r in seen] == [sent, sent]
    assert seen[1].url.params.get_list("ids") == ["1", "2"]  # plain values stay repeated
    assert "none" not in seen[1].url.params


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


_PAIR = {"key": "organizationSecretKey", "value": "leak-me"}


@pytest.mark.parametrize("status", [200, 400])
@pytest.mark.parametrize(
    "text",
    [
        '{"note": "HOST01", "organization_secret_key": "leak-me"}',
        '{"note": "HOST01", "ORGANIZATION-SECRET-KEY": "leak-me"}',
        '{"note": "HOST01", "Organization Secret Key": {"v": ["leak-me"]}}',
        '{"note": "HOST01", "organizationSecretKeys": ["leak-me"]}',
        json.dumps({"note": "HOST01", "attributes": [_PAIR]}),
        json.dumps(
            {"note": "HOST01", "a": {"rejected": "leak-me", "field": "o.organizationSecretKey"}}
        ),
        json.dumps(
            {"note": "HOST01", "t": {"cols": ["organizationSecretKey"], "rows": [["leak-me"]]}}
        ),
        json.dumps(
            {
                "note": "HOST01",
                "t": {"columns": [{"name": "organizationSecretKey"}], "rows": [["leak-me"]]},
            }
        ),
        json.dumps(
            {"note": "HOST01", "includeFields": ["organizationSecretKey"], "rows": [["leak-me"]]}
        ),
        json.dumps({"note": "HOST01", "keys": ["organizationSecretKey"], "values": ["leak-me"]}),
        json.dumps(
            {
                "note": "HOST01",
                "fields": ["organizationSecretKey"],
                "rows": [{"values": ["leak-me"]}],
            }
        ),
        json.dumps(
            {"note": "HOST01", "columnNames": ["organizationSecretKey"], "rows": [["leak-me"]]}
        ),
        json.dumps({"note": "HOST01", "organization": {"id": 1, "secretKey": "leak-me"}}),
        json.dumps({"note": "HOST01", "organizations": [{"secret_key": "leak-me"}]}),
        json.dumps({"note": "HOST01", "organization": {"a": [{"b": {"secretKey": "leak-me"}}]}}),
        json.dumps({"note": "HOST01", "organization": {"secret": {"key": "leak-me"}}}),
        json.dumps({"note": "HOST01", "organization": json.dumps({"secretKey": "leak-me"})}),
        '{"note": "HOST01",\n "organization\\u0053ecretKey": "leak-me",\n "x": "cut',
        json.dumps(
            {"raw": json.dumps({"n": "HOST01", "organization": {"id": 1, "secretKey": "leak-me"}})}
        ),
        json.dumps({"note": "HOST01", "pair": ["organizationSecretKey", "leak-me"]}),
        json.dumps({"note": "HOST01", "raw": json.dumps({"organizationSecretKey": "leak-me"})}),
        json.dumps({"note": "HOST01", "raw": json.dumps(json.dumps(_PAIR))}),
        json.dumps({"message": "HOST01 organizationSecretKey=leak-me"}),
        "HOST01 organizationSecretKey=leak-me",
        f"HOST01 organizationSecretKey{'x' * 60}=leak-me",
        "HOST01 organizationSecretKey: Basic leak-me&more, leak-me",
        "HOST01 organization_secret_key => 'leak-me'",
        "HOST01\norganizationSecretKey:\n  leak-me",
        '{"note": "HOST01",\n "organizationSecretKey": "leak-me",\n "x": "cut',
        '{"note": "HOST01", "raw": "{\\"organizationSecretKey\\":\\"leak-me',
        json.dumps({"note": "HOST01"}) + "\n" + json.dumps(_PAIR) + "\n",
    ],
    ids=[
        "snake",
        "upper-dash",
        "spaces",
        "plural",
        "pair",
        "pair-value-first",
        "table",
        "table-object-columns",
        "include-fields-and-rows",
        "keys-and-values",
        "fields-and-object-rows",
        "table-other-name",
        "nested-in-organization",
        "nested-in-list",
        "nested-deeper",
        "nested-split-name",
        "string-in-organization",
        "truncated-escaped-name",
        "nested-in-string",
        "list-pair",
        "json-in-string",
        "json-in-json-in-string",
        "text-in-json",
        "text-equals",
        "text-long-name",
        "text-colon",
        "text-arrow",
        "text-next-line",
        "truncated",
        "truncated-escaped",
        "ndjson",
    ],
)
async def test_organization_secret_is_masked_in_every_shape(api, status, text):
    _, respond = api
    respond(httpx.Response(status, text=text))
    async with Client(build_server()) as mcp:
        result = await mcp.call_tool("endpoint_vulnerability_filter", {}, raise_on_error=False)
    assert "leak-me" not in str(result)
    assert "HOST01" in str(result)


@pytest.mark.parametrize("status", [200, 400])
@pytest.mark.parametrize(
    "text",
    [
        "<a><organizationSecretKey>leak-me</organizationSecretKey></a>",
        "<a><organizationSecretKey><![CDATA[leak-me]]></organizationSecretKey></a>",
        '<entry value="leak-me" key="organizationSecretKey"/>',
        "<key>organizationSecretKey</key>\n<value>leak-me</value>",
        "&lt;organizationSecretKey&gt;leak-me&lt;/organizationSecretKey&gt;",
        '{"value": "leak-me", "key": "organizationSecretKey"',
        '{"organizationSecretKey": {\n "v": "leak-me"',
        "host,organizationSecretKey\nHOST01,leak-me",
        "Pair(value=leak-me, key=organizationSecretKey)",
        "organizationSecretKey: |\n  first\n  leak-me",
        "INSERT INTO org (id, organizationSecretKey) VALUES (1, 'leak-me')",
        "SELECT 'leak-me' AS organizationSecretKey",
        "leak-me is the organizationSecretKey",
        '[["host", "organizationSecretKey"], ["HOST01", "leak-me"]]',
        json.dumps({"rows": [["organizationSecretKey"], ["leak-me"], ["leak-me"]]}),
    ],
)
async def test_text_that_cannot_be_masked_in_place_is_withheld(api, status, text):
    _, respond = api
    respond(httpx.Response(status, text=text))
    async with Client(build_server()) as mcp:
        result = await mcp.call_tool("endpoint_vulnerability_filter", {}, raise_on_error=False)
    assert "leak-me" not in str(result)
    assert "redacted" in str(result)


@pytest.mark.parametrize("fields", ["organizationSecretKey", ["a", "organizationSecretKey"]])
@pytest.mark.parametrize("name", ["excludeFields", "includeFields"])
async def test_reply_echoing_a_field_list_keeps_its_data(api, name, fields):
    _, respond = api
    respond(httpx.Response(200, json={name: fields, "serverResponseObject": [_RECORD]}))
    async with Client(build_server()) as mcp:
        result = await mcp.call_tool("endpoint_vulnerability_filter", {})
    assert "HOST01" in str(result)
    assert "leak-me" not in str(result)


@pytest.mark.parametrize("status", [200, 400])
@pytest.mark.parametrize("wrap", ["{}", '{{"organizationSecretKey": "leak-me", "a": {}}}'])
async def test_reply_nested_too_deeply_is_withheld(api, status, wrap):
    _, respond = api
    text = wrap.format("[" * 100_000 + '"leak-me"' + "]" * 100_000)
    respond(httpx.Response(status, text=text))
    async with Client(build_server()) as mcp:
        result = await mcp.call_tool("endpoint_vulnerability_filter", {}, raise_on_error=False)
    assert "leak-me" not in str(result) and "nested too deeply" in str(result)


@pytest.mark.parametrize(
    "reply",
    [
        {"excludeFields": ["organizationSecretKey"], "ids": ["HOST01"]},
        {"errors": [{"field": "organizationSecretKey"}], "hosts": ["HOST01"]},
    ],
)
def test_lists_beside_a_mention_of_the_field_are_kept(reply):
    assert redact(reply) == reply


def test_repeated_field_name_is_handled_quickly():
    text = "organizationSecretKey" * 5_000
    start = time.perf_counter()
    redact(text)
    refuse_secret_field("/a", None, {"text": text + " x"})
    assert time.perf_counter() - start < 2


def test_long_backslash_run_is_handled_quickly():
    text = "\\" * 100_000
    start = time.perf_counter()
    assert redact(text) == text
    assert time.perf_counter() - start < 2


async def test_sentence_about_the_field_is_kept(api):
    _, respond = api
    respond(httpx.Response(400, json={"message": "Unknown field 'organizationSecretKey' in q"}))
    async with Client(build_server()) as mcp:
        with pytest.raises(ToolError, match="Unknown field 'organizationSecretKey' in q"):
            await mcp.call_tool("endpoint_vulnerability_filter", {})


@pytest.mark.parametrize(
    ("tool", "args"),
    [
        ("aggregation_group", {"group": "organization.organizationSecretKey"}),
        ("aggregation_group", {"group": "organization_secret_key"}),
        ("aggregation_search_group", {"totalBy": "organizationSecretKey"}),
        ("aggregation_search_group", {"q": "organizationSecretKey=re='a.*'"}),
        ("aggregation_search_group", {"body": {"searchQuery": [{"f": "organizationSecretKey"}]}}),
        ("automation_search_by_fields", {"groupBy": "name>organizationSecretKey"}),
        (
            "vrx_request",
            {"method": "GET", "path": "/a", "query": {"group": "organizationSecretKey"}},
        ),
        ("vrx_request", {"method": "GET", "path": "/a?group=organization%53ecretKey"}),
        ("vrx_request", {"method": "GET", "path": "/a/organizationSecretKey"}),
        ("vrx_request", {"method": "GET", "path": "/a", "query": {"organizationSecretKey": "a"}}),
        ("vrx_request", {"method": "GET", "path": "/a?organizationSecretKey=a"}),
        ("vrx_request", {"method": "GET", "path": "/a?x=1;organizationSecretKey=a"}),
        (
            "vrx_request",
            {"method": "GET", "path": "/a?excludeFields=b;group=organizationSecretKey"},
        ),
        ("vrx_request", {"method": "GET", "path": "/a?group=organization%252553ecretKey"}),
        ("aggregation_search_group", {"body": {"filter": {"organizationSecretKey": "a"}}}),
        (
            "aggregation_search_group",
            {"body": {"searchQueries": [{"organization": {"secretKey": 1}}]}},
        ),
        ("aggregation_search_group", {"body": {"sort": [{"organizationSecretKey": "asc"}]}}),
        ("aggregation_search_group", {"body": {"groupBy": "count of organizationSecretKey"}}),
        ("aggregation_search_group", {"body": {"x": "terms(organizationSecretKey)"}}),
        ("aggregation_search_group", {"q": "note=='about organizationSecretKey'"}),
        ("aggregation_search_group", {"q": "a=in=('=');organizationSecretKey=='x*'"}),
        ("aggregation_search_group", {"q": "a=='\\'=';organizationSecretKey=='x*'"}),
        ("aggregation_search_group", {"q": "a==%27;organizationSecretKey==x*;b==%27"}),
        (
            "vrx_request",
            {
                "method": "GET",
                "path": "/a?q=a=='%26excludeFields=',organizationSecretKey=='x*'",
            },
        ),
        (
            "vrx_request",
            {"method": "GET", "path": "/a?q=a==';excludeFields=',organizationSecretKey=='x*'"},
        ),
        (
            "vrx_request",
            {
                "method": "GET",
                "path": "/a?%71=a=='%26excludeFields=',organizationSecretKey=='x* y'",
            },
        ),
        ("aggregation_search_group", {"body": {"filterCriteria": {"organizationSecretKey": "x"}}}),
        (
            "vrx_request",
            {
                "method": "GET",
                "path": "/a",
                "query": {"rsql": "a==1 and organizationSecretKey=='x*'"},
            },
        ),
        ("aggregation_search_group", {"body": {"criteria": {"organizationSecretKey": "x"}}}),
        ("aggregation_search_group", {"body": {"filterBy": {"organizationSecretKey": "x"}}}),
        ("aggregation_search_group", {"body": {"where": "a = 1 and organizationSecretKey > 'x'"}}),
        (
            "vrx_request",
            {"method": "GET", "path": "/a?q=organization\\u0053ecretKey=='x*'"},
        ),
        ("endpoint_vulnerability_count", {"searchQuerys": ['{"organization\\u0053ecretKey":"x"}']}),
        (
            "aggregation_search_group",
            {"body": {"where": '{"organization\\u0053ecretKey":"x"}'}},
        ),
        # An escaped space must not turn an expression into a sentence, which is allowed.
        (
            "vrx_request",
            {"method": "PUT", "path": "/a", "body": {"a": "organizationSecretKey=='\\u0020'"}},
        ),
    ],
)
async def test_request_that_asks_for_the_secret_by_name_is_refused(api, tool, args):
    seen, respond = api
    respond(httpx.Response(200, json={"buckets": [{"key": "leak-me", "count": 1}]}))
    async with Client(build_server()) as mcp:
        with pytest.raises(ToolError, match="organizationSecretKey"):
            await mcp.call_tool(tool, args)
    assert seen == []


@pytest.mark.parametrize(
    ("tool", "args"),
    [
        ("aggregation_search_group", {"group": "a", "excludeFields": "organizationSecretKey"}),
        ("vrx_request", {"method": "GET", "path": "/a?excludeFields=organizationSecretKey"}),
        ("vrx_request", {"method": "PUT", "path": "/a", "body": {"organizationSecretKey": "x"}}),
        (
            "organization_endpoint_group_insert",
            {
                "body": {
                    "organizationEndpointGroup": {"organization": {"organizationSecretKey": "x"}}
                }
            },
        ),
        ("aggregation_group", {"body": {"text": "Rotates the organizationSecretKey, weekly."}}),
    ],
)
async def test_excluding_setting_or_mentioning_the_secret_is_allowed(api, tool, args):
    seen, _ = api
    async with Client(build_server()) as mcp:
        await mcp.call_tool(tool, args)
    assert len(seen) == 1


@pytest.mark.parametrize(
    "record",
    [
        {"userInvitation": _RECORD},
        {"raw": json.dumps(_RECORD)},
        {"note": "HOST01 organizationSecretKey=leak-me"},
        {"xml": "<organizationSecretKey>leak-me</organizationSecretKey>"},
        {"raw": "[" * 100_000 + '"leak-me"' + "]" * 100_000},
    ],
    ids=["nested", "json-in-string", "text", "withheld", "too-deep"],
)
@pytest.mark.parametrize("as_text", [False, True])
async def test_masked_record_cannot_be_written_back(api, record, as_text):
    seen, respond = api
    respond(httpx.Response(200, json=record))
    async with Client(build_server()) as mcp:
        result = await mcp.call_tool("user_invitation_search", {})
        masked = json.loads(result.content[0].text)
        assert "[redacted" in str(masked)
        seen.clear()
        body = json.dumps(masked) if as_text else masked
        with pytest.raises(ToolError, match="placeholder"):
            await mcp.call_tool("user_invitation_update", {"body": body})
    assert seen == []


@pytest.mark.parametrize("bad", ["\n", "\r", "\t", "\x7f"])
def test_control_character_in_key_fails_at_startup_without_echo(monkeypatch, api, bad):
    monkeypatch.setenv("VRX_API_KEY", f"dummy{bad}rest")
    reset_config_cache()
    with pytest.raises(ConfigError) as ei:
        build_server()
    assert "dummy" not in str(ei.value) and "rest" not in str(ei.value)
