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
# The only words that may stand beside the name in a text that is kept: others may be the value.
_PLAIN_WORDS = frozenset(
    "a allowed an and argument at attribute be blank body by cannot column could does"
    " duplicate empty error exist expected field filter for found group has in invalid is it"
    " key missing must name no not null object of on or organization parameter path property"
    " query q read request required search should sort supported the this to unexpected"
    " unknown unrecognized unsupported value was with".split()
)
# A JSON escape of a printable character, which can hide the name: organization\u0053ecretKey.
# The lookbehind keeps a long run of backslashes from being scanned again from each one.
_ESCAPE = re.compile(r"(?<!\\)\\+u00([2-7][0-9a-f])", re.IGNORECASE)
_ORGANIZATION = re.compile(r"organi[sz]ations?$", re.IGNORECASE)
_SECRET_KEY = re.compile(r"secret[\W_]{0,3}key", re.IGNORECASE)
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


def _unescape(text: str) -> str:
    """Undo the JSON escapes a JSON reader would, so an escaped name is still seen."""
    return _ESCAPE.sub(lambda m: chr(int(m[1], 16)), text)


def _mentions(text: str) -> bool:
    """Whether a part of a request names the field, plainly or with JSON escapes."""
    return _NAMED.search(_unescape(text)) is not None


def _names_field(value: Any) -> bool:
    """Whether a value is the field's name and nothing else."""
    return isinstance(value, str) and _ONLY_NAME.fullmatch(value) is not None


def _is_plain_mention(text: str) -> bool:
    """Whether a text that names the field has only everyday words beside the name."""
    words = _NAMED.sub("", text).lower().split()
    return all(word.strip("'\"`.,;:()") in _PLAIN_WORDS | {""} for word in words)


def _redact_text(text: str, parent: str, inside: bool) -> str:
    unescaped = _unescape(text)
    named = _NAMED.search(unescaped)
    if named or text.lstrip()[:1] in ("{", "["):
        try:
            parsed = json.loads(text)
            clean = redact(parsed, parent, inside)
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
    text = unescaped
    unassigned = _NAMED.search(_ASSIGNMENT.sub("", text))
    if _BLOCK_VALUE.search(text) or (unassigned and not _is_plain_mention(text)):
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


def redact(value: Any, parent: str = "", inside: bool = False) -> Any:
    """Mask the secret in a parsed reply or a text.

    ``parent`` is the key the value was under, ``inside`` whether an organization is further up.
    """
    inside = inside or _ORGANIZATION.search(parent) is not None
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
            path = f"{parent}.{k}"
            return (
                _NAMED.search(path) is not None  # also {"organization": {"secretKey"
                or (inside and _SECRET_KEY.search(path) is not None)
                or (paired and not _names_field(v))
                or (table and isinstance(v, list) and not _COLUMNS.search(k))
                or (named_beside and k.lower() not in echo and _holds_bare_values(v))
            )

        return {k: MASK if holds_secret(k, v) else redact(v, k, inside) for k, v in value.items()}
    if isinstance(value, list):
        paired = any(map(_names_field, value))
        # [["organizationSecretKey"], ["..."]]: a header row, so any other row may hold it.
        header = any(map(_lists_field, value))
        return [
            MASK
            if (paired and not _names_field(v))
            or (header and isinstance(v, list) and not _lists_field(v))
            else redact(v, parent, inside)
            for v in value
        ]
    if isinstance(value, str):
        return _redact_text(value, parent, inside)
    return value


def _asks_for_secret(value: Any, key: str = "", selects: bool = False) -> bool:
    if key.lower() == "excludefields":
        return False
    selects = selects or _SELECTS.search(key) is not None
    if isinstance(value, dict):
        return any(
            (selects and _mentions(f"{key}.{k}")) or _asks_for_secret(v, k, selects)
            for k, v in value.items()
        )
    if isinstance(value, (list, tuple)):
        return any(_asks_for_secret(v, key, selects) for v in value)
    if not isinstance(value, str):
        return False
    mentioned = _mentions(value)
    if selects:  # a quoted mention counts too: where a string ends depends on the server's parser
        return mentioned
    # Elsewhere a sentence may mention the field; a name or an expression has no spaces.
    return _names_field(_unescape(value)) or (mentioned and re.search(r"\s", value.strip()) is None)


def refuse_secret_field(path: str, params: dict[str, Any] | None, body: Any) -> None:
    """Refuse a request that groups, sorts or filters by the secret, or would write back its mask.

    A bucket would hold it as a bare value that can't be recognised in the reply, and a
    filter could be used to guess it. Setting it in a body, or excluding it, is fine.
    A record that was read and sent back would save the mask in place of the real value.
    """
    route, _, query = path.partition("?")
    pairs = (params or {}).items()
    if (
        _mentions(fully_unquote(route))
        # No parsing: where a parameter ends depends on the server.
        or _mentions(fully_unquote(_EXCLUDED.sub("", query)))
        or any(_mentions(fully_unquote(name)) for name, _ in pairs)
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
