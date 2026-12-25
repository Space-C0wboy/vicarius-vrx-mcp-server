"""Generate FastMCP tool modules from the Vicarius vRx OpenAPI spec.

Reads an OpenAPI 3 document and emits one module per controller tag into
src/vrx_mcp/tools/_generated/, plus docs/ENDPOINTS.md. Output is deterministic
(sorted, LF newlines) so it can be committed and reviewed in diffs.

Usage:
    python scripts/generate_from_openapi.py ["Reference Material/api-docs.json"]
"""

from __future__ import annotations

import hashlib
import json
import keyword
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_SPEC = Path("Reference Material/api-docs.json")
DEFAULT_OUT_DIR = Path("src/vrx_mcp/tools/_generated")
DEFAULT_DOC = Path("docs/ENDPOINTS.md")

# When loaded via importlib (e.g. tests using spec_from_file_location without
# registering in sys.modules), @dataclass with `from __future__ import annotations`
# fails resolving cls.__module__ in sys.modules. Register a module object whose
# __dict__ IS this module's globals so dataclass field resolution succeeds.
if __name__ not in sys.modules:
    import types as _types

    _self = _types.ModuleType(__name__)
    _self.__dict__.update(globals())
    sys.modules[__name__] = _self

_HTTP_METHODS = ("get", "post", "put", "delete", "patch")
_SCALAR_ANNOT = {"string": "str", "integer": "int", "number": "float", "boolean": "bool"}

# Search-style POSTs that are GET/POST twins of the same operation — used ONLY for
# deduping (we keep the POST and drop the redundant GET). Match by path suffix or summary.
_SEARCH_PATH_RE = re.compile(r"/(search|searchByFields|filter|searchGroup|group)$")
_SEARCH_SUMMARIES = {"returns events", "get object by connection"}

# Broader set of POSTs that are actually READS (search/count/list/lookup), not writes —
# used for read/write classification (so they stay available in read-only mode). vRx uses
# POST for several read operations: */search*, */filter, */count, */searchByObjects, and a
# few "returns list ..." endpoints. Summaries are matched with trailing punctuation stripped.
_READ_POST_PATH_RE = re.compile(
    r"/(search|searchByFields|searchByObjects|filter|searchGroup|group|count)$"
)
_READ_POST_SUMMARIES = {
    "returns events",
    "get object by connection",
    "count objects by stuff",
    "returns list of patches",
}

# Curated descriptions for high-traffic domains (seeded from the portal API library).
OVERRIDES: dict[str, str] = {
    "vulnerability_search": (
        "Search vulnerabilities/CVEs. RSQL `q` filter, e.g. "
        "q=vulnerabilitySensitivityLevel.sensitivityLevelName=='Critical'. "
        "size<=500, from<=10000."
    ),
    "endpoint_search": (
        "Search endpoints (assets). RSQL `q` filter, e.g. q=endpointName=='HOST01'. "
        "size<=500, from<=10000; use sort + seek paging beyond 10000."
    ),
}

# Correct any misclassified mutating/non-mutating operations: tool_name -> mutating bool.
MUTATING_OVERRIDES: dict[str, bool] = {}

# MCP tool names must be <= 64 characters. A few generated names exceed that; map them to
# readable short names here. Any unmapped over-limit name falls back to deterministic
# truncation (_fit_tool_name), so generation can never emit an invalid name.
_MAX_TOOL_NAME = 64
TOOL_NAME_OVERRIDES: dict[str, str] = {
    "organization_endpoint_external_reference_external_references_search": "org_endpoint_external_references_search",
    "organization_endpoint_publisher_operating_systems_locate_object_position": "org_endpoint_publisher_os_locate_position",
}


def _fit_tool_name(name: str) -> str:
    """Return a tool name <= _MAX_TOOL_NAME chars (MCP limit), deterministically.

    Prefers a hand-picked short name from TOOL_NAME_OVERRIDES; otherwise truncates and
    appends a short hash of the original so the result stays unique and stable.
    """
    if name in TOOL_NAME_OVERRIDES:
        return TOOL_NAME_OVERRIDES[name]
    if len(name) <= _MAX_TOOL_NAME:
        return name
    digest = hashlib.sha256(name.encode()).hexdigest()[:6]
    return name[: _MAX_TOOL_NAME - 7].rstrip("_") + "_" + digest


@dataclass
class Operation:
    domain: str
    tool_name: str
    method: str
    path: str
    summary: str
    mutating: bool
    path_params: list[dict] = field(default_factory=list)
    query_params: list[dict] = field(default_factory=list)
    has_body: bool = False
    body_required: bool = False


@dataclass
class Domain:
    module_name: str
    operations: list[Operation]


def _snake(name: str) -> str:
    name = name.replace("-controller-impl", "")
    name = re.sub(r"[^0-9a-zA-Z]+", "_", name)
    name = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name)
    return name.lower().strip("_")


def safe_param_name(name: str) -> str:
    """Map a wire param name to a valid, non-keyword Python identifier."""
    py = re.sub(r"[^0-9a-zA-Z_]", "_", name)
    if not py or py[0].isdigit():
        py = "p_" + py
    if keyword.iskeyword(py):
        py = py + "_"
    return py


def _action_from_path(path: str) -> str:
    segs = [s for s in path.split("/") if s and not s.startswith("{")]
    return _snake(segs[-1]) if segs else "root"


def _is_search(path: str, summary: str) -> bool:
    """True for search-style ops that are GET/POST twins (used for dedup)."""
    if _SEARCH_PATH_RE.search(path):
        return True
    return summary.strip().rstrip(".").lower() in _SEARCH_SUMMARIES


def _is_read_post(path: str, summary: str) -> bool:
    """True when a POST is actually a read (search/count/list), so it isn't a mutation."""
    if _READ_POST_PATH_RE.search(path):
        return True
    return summary.strip().rstrip(".").lower() in _READ_POST_SUMMARIES


def _classify_mutating(method: str, path: str, summary: str) -> bool:
    if method in ("put", "delete", "patch"):
        return True
    if method == "post":
        return not _is_read_post(path, summary)
    return False  # get


def collect_domains(spec: dict) -> list[Domain]:
    """Parse the spec into Domains of deduped, classified Operations (sorted, deterministic)."""
    raw: dict[str, list[Operation]] = {}
    # path -> {method: operation dict} to detect GET/POST search twins.
    for path in sorted(spec.get("paths", {})):
        methods = spec["paths"][path]
        present = {m: methods[m] for m in _HTTP_METHODS if m in methods}

        # GET/POST search twin: same path, both verbs, search-style -> keep POST only.
        if "get" in present and "post" in present:
            g, p = present["get"], present["post"]
            if _is_search(path, g.get("summary", "")) and _is_search(path, p.get("summary", "")):
                del present["get"]

        for method in sorted(present):
            op = present[method]
            tag = (op.get("tags") or ["untagged"])[0]
            module = _snake(tag)
            summary = op.get("summary", "") or ""
            tool_name = f"{module}_{_action_from_path(path)}"
            params = op.get("parameters", []) or []
            operation = Operation(
                domain=module,
                tool_name=tool_name,
                method=method.upper(),
                path=path,
                summary=summary,
                mutating=_classify_mutating(method, path, summary),
                path_params=[x for x in params if x.get("in") == "path"],
                query_params=[x for x in params if x.get("in") == "query"],
                has_body="requestBody" in op,
                body_required=bool((op.get("requestBody") or {}).get("required", False)),
            )
            raw.setdefault(module, []).append(operation)

    # Resolve duplicate tool names within a domain with deterministic suffixes.
    domains: list[Domain] = []
    for module in sorted(raw):
        ops = sorted(raw[module], key=lambda o: (o.path, o.method))
        seen: dict[str, int] = {}
        for o in ops:
            if o.tool_name in seen:
                seen[o.tool_name] += 1
                o.tool_name = f"{o.tool_name}_{seen[o.tool_name]}"
            else:
                seen[o.tool_name] = 0
        for o in ops:
            if o.tool_name in MUTATING_OVERRIDES:
                o.mutating = MUTATING_OVERRIDES[o.tool_name]
        # Enforce the MCP 64-char tool-name limit, keeping names unique within the domain.
        fitted_seen: set[str] = set()
        for o in ops:
            fitted = _fit_tool_name(o.tool_name)
            n = 1
            while fitted in fitted_seen:
                suffix = f"_{n}"
                fitted = fitted[: _MAX_TOOL_NAME - len(suffix)] + suffix
                n += 1
            fitted_seen.add(fitted)
            o.tool_name = fitted
        domains.append(Domain(module_name=module, operations=ops))
    return domains


def _annot(schema: dict) -> str:
    return _SCALAR_ANNOT.get((schema or {}).get("type"), "Any")


def _py_param(py_name: str, annot: str, desc: str, required: bool) -> str:
    if required:
        return f"        {py_name}: Annotated[{annot}, Field(description={json.dumps(desc)})],"
    return (
        f"        {py_name}: Annotated[{annot} | None, "
        f"Field(default=None, description={json.dumps(desc)})] = None,"
    )


def _constraint_hints(op: Operation) -> str:
    """Auto-derived description suffix listing required params, enum values and page defaults.

    Read tools keep every query param and body optional (loosely typed), so the spec's
    ``required`` flags and ``enum`` constraints would otherwise be invisible to the model.
    This surfaces them in the description for every tool, e.g.
    "Required: searchQueries, softwareType. Allowed values: softwareType=APP|OS."
    """
    all_params = op.path_params + op.query_params
    required = [p["name"] for p in all_params if p.get("required")]
    enums = [
        f"{p['name']}={'|'.join(str(v) for v in (p.get('schema') or {}).get('enum'))}"
        for p in all_params
        if (p.get("schema") or {}).get("enum")
    ]
    # Without these, a list cut off at the API's page size looks complete.
    page = [
        f"{p['name']}={p['schema']['default']}"
        for p in op.query_params
        if p["name"] in ("from", "size") and "default" in (p.get("schema") or {})
    ]
    parts: list[str] = []
    if required:
        parts.append("Required: " + ", ".join(required) + ".")
    if op.body_required:
        parts.append("Requires a JSON request body.")
    if enums:
        parts.append("Allowed values: " + "; ".join(enums) + ".")
    if page:
        parts.append("Defaults: " + ", ".join(page) + ".")
    return " ".join(parts)


def _emit_tool(op: Operation) -> str:
    lines: list[str] = []
    base = OVERRIDES.get(
        op.tool_name, f"{op.domain} · {op.method} {op.path} — {op.summary}".strip(" —")
    )
    hints = _constraint_hints(op)
    desc = f"{base} {hints}".strip() if hints else base
    lines.append(f"    @mcp.tool(name={json.dumps(op.tool_name)}, description={json.dumps(desc)})")
    sig = [f"    async def {op.tool_name}("]

    # Path params: required, no default.
    path_map: list[str] = []
    for p in op.path_params:
        py = safe_param_name(p["name"])
        annot = _annot(p.get("schema", {}))
        sig.append(
            f"        {py}: Annotated[{annot}, Field(description={json.dumps('path param ' + p['name'])})],"
        )
        path_map.append(f"{json.dumps(p['name'])}: {py}")

    # Query params and body: a write enforces the spec's required flags. Reads stay optional.
    required_sig: list[str] = []
    optional_sig: list[str] = []
    query_map: list[str] = []
    for p in op.query_params:
        py = safe_param_name(p["name"])
        annot = _annot(p.get("schema", {}))
        required = op.mutating and bool(p.get("required"))
        line = _py_param(py, annot, f"query param {p['name']} ({annot})", required)
        (required_sig if required else optional_sig).append(line)
        query_map.append(f"{json.dumps(p['name'])}: {py}")

    # Body param.
    body_arg = "None"
    if op.has_body:
        required = op.mutating and op.body_required
        line = _py_param("body", "Any", "JSON request body", required)
        (required_sig if required else optional_sig).append(line)
        body_arg = "body"

    sig.extend(required_sig + optional_sig)
    sig.append("    ) -> Any:")
    lines.extend(sig)
    path_params_literal = "{" + ", ".join(path_map) + "}"
    query_literal = "{" + ", ".join(query_map) + "}"
    # Tells the client that this non-GET is safe to retry.
    read_arg = ", read=True" if op.method != "GET" and not op.mutating else ""
    lines.append(
        f"        return await execute_request({json.dumps(op.method)}, "
        f"{json.dumps(op.path)}, path_params={path_params_literal}, "
        f"query={query_literal}, body={body_arg}{read_arg})"
    )
    return "\n".join(lines)


_MODULE_HEADER = '''"""Vicarius vRx MCP tools for domain: {domain}.

GENERATED by scripts/generate_from_openapi.py — DO NOT EDIT BY HAND.
Edit the generator (its OVERRIDES / MUTATING_OVERRIDES maps) and regenerate.
"""

from __future__ import annotations

from typing import {typing_imports}

from fastmcp import FastMCP
{pydantic_import}from .._common import execute_request


def register(mcp: FastMCP, *, read_only: bool) -> None:
'''


def _emit_module(domain: Domain) -> str:
    non_mut = [o for o in domain.operations if not o.mutating]
    mut = [o for o in domain.operations if o.mutating]
    # Only import Annotated/Field when some operation actually declares params or a body;
    # otherwise ruff (F401) flags the unused imports in param-less domains.
    needs_field = any(o.path_params or o.query_params or o.has_body for o in domain.operations)
    typing_imports = "Annotated, Any" if needs_field else "Any"
    pydantic_import = "from pydantic import Field\n\n" if needs_field else "\n"
    header = _MODULE_HEADER.format(
        domain=domain.module_name,
        typing_imports=typing_imports,
        pydantic_import=pydantic_import,
    )
    body = [header]
    body.append("    # --- Non-mutating tools (always registered) ---")
    if non_mut:
        body.append("\n\n".join(_emit_tool(o) for o in non_mut))
    else:
        body.append("    pass")
    if mut:
        body.append("\n    # --- Mutating tools (registered only when not read_only) ---")
        body.append("    if not read_only:")
        # Indent mutating tools one extra level under the if-block.
        for o in mut:
            body.append("\n".join("    " + ln if ln else ln for ln in _emit_tool(o).split("\n")))
    return "\n".join(body) + "\n"


def _emit_init(domains: list[Domain]) -> str:
    names = [d.module_name for d in domains]
    lines = ['"""GENERATED — DO NOT EDIT. Aggregates every generated domain module."""', ""]
    lines.append("from __future__ import annotations")
    lines.append("")
    # Parenthesized multiline import keeps ruff's isort (I001) happy.
    lines.append("from . import (")
    for n in names:
        lines.append(f"    {n},")
    lines.append(")")
    lines.append("")
    joined = ", ".join(names)
    lines.append(f"GENERATED_MODULES = [{joined}]")
    lines.append("")
    return "\n".join(lines)


def _emit_doc(domains: list[Domain]) -> str:
    lines = [
        "# vRx MCP Tool Catalog",
        "",
        "| Tool | Method | Path | Mutating |",
        "|------|--------|------|:--------:|",
    ]
    for d in domains:
        for o in d.operations:
            lines.append(
                f"| `{o.tool_name}` | {o.method} | `{o.path}` | {'yes' if o.mutating else 'no'} |"
            )
    return "\n".join(lines) + "\n"


def generate(spec_path: Path, out_dir: Path, doc_path: Path) -> None:
    spec = json.loads(Path(spec_path).read_text(encoding="utf-8"))
    domains = collect_domains(spec)
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    for d in domains:
        (out_dir / f"{d.module_name}.py").write_text(
            _emit_module(d), encoding="utf-8", newline="\n"
        )
    (out_dir / "__init__.py").write_text(_emit_init(domains), encoding="utf-8", newline="\n")
    Path(doc_path).parent.mkdir(parents=True, exist_ok=True)
    Path(doc_path).write_text(_emit_doc(domains), encoding="utf-8", newline="\n")


def main(argv: list[str]) -> int:
    if len(argv) > 1:
        raw_arg = argv[1]
        if not any(raw_arg.endswith(ext) for ext in (".json", ".yaml", ".yml")):
            print(f"Error: spec file must be .json, .yaml, or .yml: {raw_arg}", file=sys.stderr)
            return 1
        spec_path = Path(raw_arg).resolve()
        if not spec_path.is_file():
            print(f"Error: spec file not found: {spec_path}", file=sys.stderr)
            return 1
    else:
        spec_path = DEFAULT_SPEC
    generate(spec_path, DEFAULT_OUT_DIR, DEFAULT_DOC)
    print(f"Generated tools from {spec_path} into {DEFAULT_OUT_DIR}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
