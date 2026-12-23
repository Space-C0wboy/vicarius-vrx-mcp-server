"""Keep ``organizationSecretKey``, which vRx nests in many responses, out of tool output."""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import parse_qs, unquote

MASK = "[redacted]"
_WITHHELD = "[redacted: this text names organizationSecretKey and could not be masked in place]"

_NAME = r"organi[sz]ations?[\W_]{0,3}secret[\W_]{0,3}key\w*"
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
_COLUMNS = re.compile(r"col(?:umn)?s|headers?|fields", re.IGNORECASE)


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
        except ValueError:
            pass
    if not named or _names_field(text):
        return text
    try:  # one JSON document per line
        lines = [json.loads(line) for line in text.splitlines() if line.strip()]
        return "\n".join(json.dumps(redact(line), ensure_ascii=False) for line in lines)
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


def redact(value: Any, parent: str = "") -> Any:
    """Mask the secret in a parsed reply or a text; ``parent`` is the key the value was under."""
    if isinstance(value, dict):
        # {"key": "organizationSecretKey", "value": ...}: everything beside the name may be it,
        # unless the reply only repeats which fields were asked for.
        paired = any(
            _names_field(v) and k.lower() not in ("excludefields", "includefields")
            for k, v in value.items()
        )
        # {"columns": ["organizationSecretKey"], "rows": [["..."]]}: so may any list beside it.
        table = any(_COLUMNS.fullmatch(k) and _lists_field(v) for k, v in value.items())

        def holds_secret(k: str, v: Any) -> bool:
            return (
                _NAMED.search(f"{parent}.{k}") is not None  # also {"organization": {"secretKey"
                or (paired and not _names_field(v))
                or (table and isinstance(v, list) and not _COLUMNS.fullmatch(k))
            )

        return {k: MASK if holds_secret(k, v) else redact(v, k) for k, v in value.items()}
    if isinstance(value, list):
        paired = any(map(_names_field, value))
        return [MASK if paired and not _names_field(v) else redact(v, parent) for v in value]
    if isinstance(value, str):
        return _redact_text(value)
    return value


def _asks_for_secret(value: Any) -> bool:
    if isinstance(value, dict):
        return any(_asks_for_secret(v) for k, v in value.items() if k.lower() != "excludefields")
    if isinstance(value, (list, tuple)):
        return any(_asks_for_secret(v) for v in value)
    return isinstance(value, str) and _NAMED.search(unquote(value)) is not None


def refuse_secret_field(path: str, params: Any, body: Any) -> None:
    """Refuse a request that groups, sorts or filters by the secret.

    A bucket would hold it as a bare value that can't be recognised in the reply, and a
    filter could be used to guess it. Setting it in a body, or excluding it, is fine.
    """
    route, _, query = path.partition("?")
    if any(map(_asks_for_secret, (route, parse_qs(query), params, body))):
        raise ValueError("organizationSecretKey cannot be used as a field in a request")
