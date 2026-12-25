# Changelog

## Unreleased

- Fix: `scripts/generate_from_openapi.py` now refuses a `.yaml` or `.yml` spec with a one-line error. It only reads JSON, so before, such a file ended in a traceback.
- Fix: an empty `LOG_LEVEL` now means `INFO`, and an unknown one is a one-line configuration error with exit code 2. Before, both ended startup with a traceback.
- Fix: `vrx_mcp.__version__` and the `User-Agent` now report the installed package version. 0.1.2 to 0.2.1 called themselves 0.1.1.
- Fix: list tools with a default page now say so in their description, such as `Defaults: from=0, size=10.`, so a list cut off at 10 rows is not taken for the whole list.
- Fix: write tools now mark the query parameters and request body that the API requires as required in their schema, so a call without them fails locally. Both `*_delete_many` tools also refuse an empty `q`, or one that is a JSON list or object. Read tools are unchanged.
- Fix: a redirect (3xx) reply now returns its status and address, as `{"status": 302, "location": "..."}`. Before, it came back as an empty string, so `organization_scan_input_redirect` and `publisher_product_photos_redirect_to_publisher_product_photo` could not give you the file's address. The redirect is still not followed.
- Fix: `vrx_request` no longer drops filters without a word. A `query` that is not an object, such as the string `automationName=Weekly`, is now an error, and so is giving parameters in `query` when `path` already has a query string. Before, the request went out without them and could return unfiltered records.
- Security: a request that names `organizationSecretKey` with JSON escapes (`organization\u0053ecretKey`), in the path, a parameter or a body, is now refused like the plain spelling.
- Security: `organizationSecretKey` is now also masked or withheld in SQL text, in free text that puts the value before the name, in a table given as a list of rows with a header row, in cut-off JSON that escapes the name (`organization\u0053ecretKey`), and as `secretKey` at any depth inside `organization`. A text that names the field next to anything but everyday words is withheld whole, so some harmless descriptions are too.
- Fix: a `.env` file in the folder you start `vrx-mcp` from (or a parent of it) is now found when the package is installed with pip or uv. Before, the search started in the install folder, so a `VRX_READ_ONLY=true` in the file could be missed without a word. The server now logs at startup whether read-only mode is on.
- Fix: objects in a query parameter, such as `searchQuerys` on `vulnerability_count`, are sent as JSON. Before, they went out as Python text (`{'objectName': 'A'}`), and an empty `searchQuerys` was left out. Lists of plain values are still sent as repeated parameters.
- Fix: a write that times out, loses its connection or gets a 5xx is no longer sent again, which could create duplicates or mail an invitation twice. The error now says that the write may have been applied, and network errors name their type. Reads, 429s and failed connections are still retried.
- Fix: a request body that contains the `[redacted]` placeholder from an earlier reply is refused. Before, reading a record and sending it back through an update tool sent the placeholder to vRx as the organization's secret key.
- Security: the HTTP transport, when bound to `127.0.0.1` or `localhost`, now refuses a foreign `Host` or `Origin` on every supported Python and fastmcp version, so a web page can no longer reach the tools by DNS rebinding. Before, Python 3.10 (fastmcp 4.1.8) and older fastmcp versions had no such check. A server bound to `0.0.0.0` now also makes this check on requests that arrive through loopback, for example from a proxy on the same machine; that is new on every fastmcp version, 4.2.9 and later included. Behind a proxy or tunnel, set `FASTMCP_HTTP_ALLOWED_HOSTS` (see the README); `FASTMCP_HTTP_HOST_ORIGIN_PROTECTION=false` is ignored. Requires `fastmcp>=4.1.5,<5`.

## 0.2.1

- Correct the package author metadata. No code changes.

## 0.2.0

### Security

- **Breaking:** `vrx_request` rejects a full URL, a path that does not start with `/`, and `.` or `..` segments, also when they are encoded more than once or followed by `;`. Such a path could send the API key to another host, even with `VRX_READ_ONLY=true`.
- **Breaking:** An unrecognised `VRX_READ_ONLY` value (such as `enabled`) is now a startup error. Before, it silently left the write tools on.
- **Breaking:** `organizationSecretKey` is masked in results and errors, in any spelling, in name/value pairs, in JSON inside a string and in plain text. Text that cannot be masked in place, such as XML, is withheld. CSV, SQL text, tables with a header row and cut-off JSON inside a string are not reliably caught.
- **Breaking:** A request that uses `organizationSecretKey` as a field to group, sort or filter by, or as a query parameter, is refused. `excludeFields`, setting it in a body and mentioning it in a sentence outside a filter still work. Replies nested too deeply to check are withheld.
- A control character in `VRX_API_KEY` is now a startup error. Before, the request error quoted the key.

## 0.1.2

- Fix: replace `hashlib.md5` with `sha256` for tool-name deduplication hash (Snyk CWE-916).
- Fix: harden `generate_from_openapi.py` CLI argument handling — validate file extension before
  constructing the path, call `.resolve()` to canonicalize, and check file existence; refactored
  `generate()` to accept a parsed spec dict rather than a raw path (Snyk CWE-23).
- Fix: replace hardcoded placeholder string in test helper with `os.environ.get("VRX_API_KEY", "dummy")`
  to avoid static-analysis false positives on hardcoded secrets (Snyk CWE-547).
- Add `.snyk` policy file documenting the suppressed path-traversal false positive on the
  developer-only codegen script.

## 0.1.1

- Fix: two generated tool names exceeded the MCP 64-character tool-name limit
  (`organization_endpoint_publisher_operating_systems_locate_object_position`,
  `organization_endpoint_external_reference_external_references_search`), which prevented
  the server from loading in some MCP clients. They are renamed to
  `org_endpoint_publisher_os_locate_position` and `org_endpoint_external_references_search`,
  and the generator now enforces the 64-char limit for every tool name.

## 0.1.0

- Initial release: MCP server for the Vicarius vRx External Data API.
- Tools generated from the OpenAPI spec across all controller domains.
- `vrx_request` escape hatch; read-only mode; rate-limit-aware retries.
