"""Async REST client for the Vicarius vRx External Data API."""

from __future__ import annotations

import asyncio
import json as jsonlib
import logging
import random
import re
from typing import Any

import httpx

from . import __version__
from .config import Config, get_config
from .errors import VrxAPIError
from .redact import fully_unquote, redact, refuse_secret_field

logger = logging.getLogger(__name__)

_RETRYABLE_STATUS_CODES = frozenset({429, 500, 502, 503, 504})
# Raised before the request leaves, so vRx cannot have acted on it.
_NOT_SENT_ERRORS = (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout)
_MAYBE_APPLIED = " (not retried: the write may have been applied, so check before repeating it)"
_MAX_RETRIES = 3
_MAX_RETRY_AFTER_SECONDS = 60.0


def _parse_retry_after(headers: httpx.Headers) -> float | None:
    """Seconds to wait before retrying, from vRx's rate-limit header or standard Retry-After.

    vRx returns the wait time in ``X-Rate-Limit-Retry-After-Seconds`` (an integer count of
    seconds); we prefer it and fall back to the standard ``Retry-After`` integer form.
    Returns None when neither is usable.
    """
    for name in ("X-Rate-Limit-Retry-After-Seconds", "Retry-After"):
        raw = headers.get(name)
        if raw is None:
            continue
        try:
            return max(0.0, float(raw.strip()))
        except (ValueError, AttributeError):
            continue
    return None


def _query_value(name: str, value: Any) -> Any:
    """Encode objects in a query parameter as JSON; httpx would write them as Python text.

    A list of plain values stays a list, which httpx sends as repeated parameters.
    """
    nested = isinstance(value, dict) or (
        isinstance(value, list) and any(isinstance(v, (dict, list)) for v in value)
    )
    # httpx drops an empty list, but vRx requires these two. Other lists are optional filters.
    if nested or (value == [] and name in ("searchQuerys", "searchQueries")):
        return jsonlib.dumps(value)
    return value


def _check_path(path: str) -> None:
    """Reject a path that could leave the API: every request carries the API key.

    A server may decode a path more than once or drop ``;params`` before it resolves dots,
    so the check looks at the fully decoded path, without them.
    """
    decoded = fully_unquote(re.split(r"[?#]", path, maxsplit=1)[0])
    segments = [re.split(r"[;?#]", s, maxsplit=1)[0] for s in re.split(r"[/\\]", decoded)]
    if not path.startswith("/") or "." in segments or ".." in segments:
        raise ValueError("path must start with '/' and must not contain '.' or '..' segments")


class VrxClient:
    """Thin async wrapper over the vRx REST API with one connection pool.

    Sends the configured auth header on every request. Retries transient failures
    (429/5xx/network) with full-jitter backoff, honoring the server's rate-limit wait hint.
    A write is retried only on a 429 or when it was never sent: vRx may already have applied it.
    """

    def __init__(self, config: Config | None = None, transport: httpx.BaseTransport | None = None):
        self._config = config or get_config()
        self._transport = transport
        self._client: httpx.AsyncClient | None = None
        self._connect_lock = asyncio.Lock()

    async def __aenter__(self) -> VrxClient:
        await self.connect()
        return self

    async def __aexit__(self, *exc_info) -> None:
        await self.close()

    async def connect(self) -> None:
        async with self._connect_lock:
            if self._client is None:
                self._client = httpx.AsyncClient(
                    base_url=self._config.base_url,
                    timeout=self._config.timeout,
                    transport=self._transport,
                    headers={
                        self._config.auth_header: self._config.api_key,
                        "Accept": "application/json",
                        "User-Agent": f"vrx-mcp/{__version__}",
                    },
                )

    async def close(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    async def request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json: Any | None = None,
        read: bool = False,
    ) -> Any:
        """Send one request. ``read`` marks a non-GET that changes nothing, such as a search."""
        repeatable = read or method.upper() == "GET"
        _check_path(path)
        refuse_secret_field(path, params, json)
        if params:
            params = {k: _query_value(k, v) for k, v in params.items()}
        url = self._config.base_url + path
        if self._client is None:
            await self.connect()
        assert self._client is not None

        next_backoff: float | None = None
        for attempt in range(_MAX_RETRIES):
            if next_backoff is not None:
                logger.warning(
                    "Retry %d/%d — backing off %.2fs", attempt, _MAX_RETRIES - 1, next_backoff
                )
                await asyncio.sleep(next_backoff)
                next_backoff = None

            try:
                response = await self._client.request(method.upper(), url, params=params, json=json)
            except httpx.HTTPError as e:
                maybe_applied = not repeatable and not isinstance(e, _NOT_SENT_ERRORS)
                # The type is named because a timeout has an empty message.
                detail = f"{type(e).__name__} {e}".strip()
                if maybe_applied or attempt == _MAX_RETRIES - 1:
                    note = _MAYBE_APPLIED if maybe_applied else ""
                    raise VrxAPIError(0, f"Network error: {detail}{note}") from e
                logger.warning("Network error on attempt %d: %s", attempt + 1, detail)
                next_backoff = random.uniform(0, 2**attempt)
                continue

            maybe_applied = not repeatable and response.status_code >= 500
            if (
                response.status_code in _RETRYABLE_STATUS_CODES
                and not maybe_applied
                and attempt < _MAX_RETRIES - 1
            ):
                retry_after = _parse_retry_after(response.headers)
                next_backoff = (
                    min(retry_after, _MAX_RETRY_AFTER_SECONDS)
                    if retry_after is not None
                    else random.uniform(0, 2**attempt)
                )
                logger.warning("HTTP %d — will retry", response.status_code)
                continue

            if response.status_code >= 400:
                try:
                    body: Any = redact(response.json())
                except (ValueError, RecursionError):
                    body = redact(response.text)
                message = (
                    str(body.get("message") or body.get("error") or body)
                    if isinstance(body, dict)
                    else str(body)
                )
                if maybe_applied:
                    message += _MAYBE_APPLIED
                raise VrxAPIError(response.status_code, message, body)

            # Not followed: httpx would send the API key header on to the other host.
            if response.is_redirect:
                location = response.headers.get("Location")
                return redact({"status": response.status_code, "location": location})

            try:
                return redact(response.json())
            except (ValueError, RecursionError):
                return redact(response.text)

        raise VrxAPIError(0, "Max retries exceeded")  # pragma: no cover


_client: VrxClient | None = None
_client_lock = asyncio.Lock()


async def get_client() -> VrxClient:
    global _client
    async with _client_lock:
        if _client is None:
            _client = VrxClient()
            await _client.connect()
    return _client


async def shutdown_client() -> None:
    global _client
    async with _client_lock:
        if _client is not None:
            await _client.close()
            _client = None
