import json

import pytest
from fastmcp import FastMCP

from tests.test_generator import _load_generator
from vrx_mcp.tools import _common, register_all


async def _tools(monkeypatch, read_only):
    monkeypatch.setattr(
        "vrx_mcp.tools.get_config", lambda: type("C", (), {"read_only": read_only})()
    )
    mcp = FastMCP(name="t")
    register_all(mcp)
    return {t.name: t for t in await mcp.list_tools()}


async def test_write_tools_require_what_their_description_says(monkeypatch):
    reads = await _tools(monkeypatch, True)
    writes = {k: v for k, v in (await _tools(monkeypatch, False)).items() if k not in reads}
    for name, tool in writes.items():
        required = set(tool.parameters.get("required", []))
        assert ("Requires a JSON request body." in tool.description) <= ("body" in required), name
        if "Required: q." in tool.description:
            assert "q" in required, name
    assert set(writes["endpoint_delete_many"].parameters["required"]) == {"q", "body"}


@pytest.mark.parametrize("q", ["", "  ", "[]", " [ ] ", '[""]', "[null]"])
async def test_delete_many_refuses_empty_q_before_sending(monkeypatch, q):
    async def no_client():
        raise AssertionError("a request was about to be sent")

    monkeypatch.setattr(_common, "get_client", no_client)
    with pytest.raises(ValueError, match="q is empty"):
        await _common.execute_request("DELETE", "/endpoint/deleteMany", query={"q": q}, body=[])


def test_generator_puts_required_write_args_first(tmp_path):
    params = [
        {"name": "note", "in": "query", "schema": {"type": "string"}},
        {"name": "q", "in": "query", "required": True, "schema": {"type": "string"}},
    ]
    op = {"tags": ["thing"], "parameters": params, "requestBody": {"required": True}}
    spec = tmp_path / "spec.json"
    spec.write_text(json.dumps({"paths": {"/thing/deleteMany": {"delete": op}}}))
    _load_generator().generate(spec, tmp_path, tmp_path / "ENDPOINTS.md")
    code = (tmp_path / "thing.py").read_text()
    compile(code, "thing.py", "exec")
    assert "q: Annotated[str, Field(" in code
    assert "body: Annotated[Any, Field(" in code
    assert code.index("q: Annotated") < code.index("note: Annotated")
