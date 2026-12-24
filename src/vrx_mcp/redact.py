"""Keep ``organizationSecretKey``, which vRx nests in many responses, out of tool output."""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import unquote

MASK = "[redacted]"
_WITHHELD = "[redacted: this text names organizationSecretKey and could not be masked in place]"
_TOO_DEEP = "[redacted: this reply is nested too deeply to check]"

_NAME = r"organi[sz]ations?[\W_]{0,3}secret[\W_]{0,3}key\w{0,200}"
_NAMED = re.compile(_NAME, re.IGNORECASE)
# A value that is only the field's name, with or without a path in front.
_ONLY_NAME = re.compile(rf"\s*[\w.$\[\]/-]*{_NAME}[\])]*\s*", re.IGNORECASE)
_ASSIGNED = (
    _NAME + r"""(?:\\*["'`\])]|&(?:quot|apos|#34|#39|#x27);|%2[27]|\s)*(?:=>|=(?!>)|:|%3[AD])\s*"""
)
# The rest of the line goes: where a value ends can't be told in broken or free text.
_ASSIGNMENT = re.compile(rf"({_ASSIGNED})[^\r\n]+", re.IGNORECASE)
_BLOCK_VALUE = re.compile(rf"{_ASSIGNED}[\[{{|>]", re.IGNORECASE)
# Signs that the text is data, not a sentence that mentions the field.
_DATA = re.compile(
    rf"[{{<|\\\t\r\n]|&(?:lt|gt|quot|#\w+);|%[0-9a-f]{{2}}|=\W{{0,3}}{_NAME}", re.IGNORECASE
)
_COLUMNS = re.compile(r"column|cols$|header|^fields$", re.IGNORECASE)
# Request arguments that select data by a field: any mention of the secret in them counts.
_SELECTS = re.compile(
    r"^(?:q|group|where|having|must|should)\W*$|^sort|filter|quer(?:y|ie)|search|criteria|condition"
    r"|^aggs?$|aggregat|(?:group|total|order)_?by",
    re.IGNORECASE,
)
# The one query parameter that may name the secret, and only as a plain list of names.
_EXCLUDED = re.compile(r"(?:^|(?<=&))excludeFields=[\w.,]*(?=&|$)", re.IGNORECASE)


def fully_unquote(text: str) -> str:
    """Percent-decode until nothing changes, as a server that decodes more than once would."""
    for _ in range(10):
        previous, text = text, unquote(text)
        if text == previous:
            return text
    raise ValueError("path or query is percent-encoded too many times")


def _names_field(value: Any) -> bool:
    """Whether a value is the field's name and nothing else."""
    return isinstance(value, str) and _ONLY_NAME.fullmatch(value) is not None


def _redact_text(text: str) -> str:
    named = _NAMED.search(text)
    if named or text.lstrip()[:1] in ("{", "["):
        try:
            parsed = json.loads(text)
            clean = redact(parsed)
            return json.dumps(clean, ensure_ascii=False) if named or clean != parsed else text
        except RecursionError:
            return _TOO_DEEP
        except ValueError:
            pass
    if not named or _names_field(text):
        return text
    try:  # one JSON document per line
        lines = [json.loads(line) for line in text.splitlines() if line.strip()]
        return "\n".join(json.dumps(redact(line), ensure_ascii=False) for line in lines)
    except RecursionError:
        return _TOO_DEEP
    except ValueError:
        pass
    unassigned = _NAMED.search(_ASSIGNMENT.sub("", text))
    if _BLOCK_VALUE.search(text) or (unassigned and _DATA.search(text)):
        return _WITHHELD
    return _ASSIGNMENT.sub(rf"\1{MASK}", text)


def _lists_field(columns: Any) -> bool:
    """Whether a table's columns, given as names or as objects, include the field."""
    return isinstance(columns, list) and any(
        any(map(_names_field, c.values())) if isinstance(c, dict) else _names_field(c)
        for c in columns
    )


def _holds_bare_values(rows: Any) -> bool:
    """Whether a list has a value in it that no key names and that is not the field's own name."""
    return (
        isinstance(rows, list)
        and any(not isinstance(row, dict) and not _names_field(row) for row in rows)
        and not _lists_field(rows)
    )


def redact(value: Any, parent: str = "") -> Any:
    """Mask the secret in a parsed reply or a text; ``parent`` is the key the value was under."""
    if isinstance(value, dict):
        echo = ("excludefields", "includefields")  # a reply may repeat which fields were asked for
        # {"key": "organizationSecretKey", "value": ...}: everything beside the name may be it.
        paired = any(_names_field(v) and k.lower() not in echo for k, v in value.items())
        # {"columns": ["organizationSecretKey"], "rows": [["..."]]}: so may any list beside it.
        table = any(_COLUMNS.search(k) and _lists_field(v) for k, v in value.items())
        # Under any other name, only lists of bare values: objects still carry their field names.
        named_beside = any(
            isinstance(v, list) and any(map(_names_field, v)) and k.lower() != "excludefields"
            for k, v in value.items()
        )

        def holds_secret(k: str, v: Any) -> bool:
            return (
                _NAMED.search(f"{parent}.{k}") is not None  # also {"organization": {"secretKey"
                or (paired and not _names_field(v))
                or (table and isinstance(v, list) and not _COLUMNS.search(k))
                or (named_beside and k.lower() not in echo and _holds_bare_values(v))
            )

        return {k: MASK if holds_secret(k, v) else redact(v, k) for k, v in value.items()}
    if isinstance(value, list):
        paired = any(map(_names_field, value))
        return [MASK if paired and not _names_field(v) else redact(v, parent) for v in value]
    if isinstance(value, str):
        return _redact_text(value)
    return value


def _asks_for_secret(value: Any, key: str = "", selects: bool = False) -> bool:
    if key.lower() == "excludefields":
        return False
    selects = selects or _SELECTS.search(key) is not None
    if isinstance(value, dict):
        return any(
            (selects and _NAMED.search(f"{key}.{k}")) or _asks_for_secret(v, k, selects)
            for k, v in value.items()
        )
    if isinstance(value, (list, tuple)):
        return any(_asks_for_secret(v, key, selects) for v in value)
    if not isinstance(value, str):
        return False
    mentioned = _NAMED.search(value) is not None
    if selects:  # a quoted mention counts too: where a string ends depends on the server's parser
        return mentioned
    # Elsewhere a sentence may mention the field; a name or an expression has no spaces.
    return _names_field(value) or (mentioned and re.search(r"\s", value.strip()) is None)


def refuse_secret_field(path: str, params: dict[str, Any] | None, body: Any) -> None:
    """Refuse a request that groups, sorts or filters by the secret, or would write back its mask.

    A bucket would hold it as a bare value that can't be recognised in the reply, and a
    filter could be used to guess it. Setting it in a body, or excluding it, is fine.
    A record that was read and sent back would save the mask in place of the real value.
    """
    route, _, query = path.partition("?")
    pairs = (params or {}).items()
    if (
        _NAMED.search(fully_unquote(route))
        # No parsing: where a parameter ends depends on the server.
        or _NAMED.search(fully_unquote(_EXCLUDED.sub("", query)))
        or any(_NAMED.search(fully_unquote(name)) for name, _ in pairs)
        or any(
            _asks_for_secret(fully_unquote(v) if isinstance(v, str) else v, name, selects=True)
            for name, v in pairs
        )
        or _asks_for_secret(body)
    ):
        raise ValueError("organizationSecretKey cannot be used as a field in a request")
    text = json.dumps(body)
    if any(mask in text for mask in (MASK, _WITHHELD, _TOO_DEEP)):
        raise ValueError(
            "the body contains a '[redacted' placeholder from an earlier reply, which would be "
            "saved over the real value; leave that field out or give its real value"
        )
