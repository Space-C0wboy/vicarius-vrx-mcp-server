"""Server configuration, loaded once and validated from the environment."""

from __future__ import annotations

import os
from dataclasses import dataclass

from dotenv import find_dotenv, load_dotenv

from .errors import ConfigError

# The working folder first; a plain load_dotenv() only looks upwards from this file, which is in
# site-packages once installed. It stays as the fallback for a source checkout run from elsewhere.
load_dotenv(find_dotenv(usecwd=True))
load_dotenv()

_TRUTHY = {"1", "true", "yes", "on"}
_FALSY = {"", "0", "false", "no", "off"}
_LOG_LEVELS = ("CRITICAL", "FATAL", "ERROR", "WARNING", "WARN", "INFO", "DEBUG", "NOTSET")


@dataclass(frozen=True)
class Config:
    api_key: str
    base_url: str
    auth_header: str
    read_only: bool
    timeout: float
    log_level: str
    http_host: str
    http_port: int

    @classmethod
    def from_env(cls) -> Config:
        api_key = os.getenv("VRX_API_KEY", "").strip()
        if not api_key:
            raise ConfigError("VRX_API_KEY is required. Set it in your environment or .env file.")

        if any(ord(c) < 32 or ord(c) == 127 for c in api_key):
            # httpx quotes an illegal header value in its error, which would expose the key.
            raise ConfigError("VRX_API_KEY contains a control character (line break?).")

        base_url = os.getenv("VRX_BASE_URL", "").strip().rstrip("/")
        if not base_url:
            raise ConfigError(
                "VRX_BASE_URL is required (e.g. "
                "https://<dashboard>.vicarius.cloud/vicarius-external-data-api). "
                "Set it in your environment or .env file."
            )
        if not base_url.startswith(("http://", "https://")):
            raise ConfigError(
                f"VRX_BASE_URL must start with http:// or https:// (got {base_url!r})"
            )

        auth_header = os.getenv("VRX_AUTH_HEADER", "vicarius-token").strip() or "vicarius-token"
        read_only_raw = os.getenv("VRX_READ_ONLY", "false").strip().lower()
        if read_only_raw not in _TRUTHY | _FALSY:
            # A typo must not silently register the write tools.
            raise ConfigError(f"VRX_READ_ONLY must be true or false (got {read_only_raw!r})")
        read_only = read_only_raw in _TRUTHY

        try:
            timeout = float(os.getenv("VRX_TIMEOUT", "60"))
        except ValueError as e:
            raise ConfigError(f"VRX_TIMEOUT must be a number: {e}") from e

        log_level = os.getenv("LOG_LEVEL", "").strip().upper() or "INFO"
        if log_level not in _LOG_LEVELS:
            raise ConfigError(
                f"LOG_LEVEL must be one of {', '.join(_LOG_LEVELS)} (got {log_level!r})"
            )
        http_host = os.getenv("MCP_HTTP_HOST", "127.0.0.1")
        try:
            http_port = int(os.getenv("MCP_HTTP_PORT", "8765"))
        except ValueError as e:
            raise ConfigError(f"MCP_HTTP_PORT must be an integer: {e}") from e

        return cls(
            api_key=api_key,
            base_url=base_url,
            auth_header=auth_header,
            read_only=read_only,
            timeout=timeout,
            log_level=log_level,
            http_host=http_host,
            http_port=http_port,
        )


_config: Config | None = None


def get_config() -> Config:
    global _config
    if _config is None:
        _config = Config.from_env()
    return _config


def reset_config_cache() -> None:
    global _config
    _config = None
