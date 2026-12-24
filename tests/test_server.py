import os
import subprocess
import sys

import pytest

from vrx_mcp import config as config_mod


@pytest.fixture(autouse=True)
def _reset(monkeypatch):
    monkeypatch.delenv("VRX_API_KEY", raising=False)
    monkeypatch.delenv("VRX_BASE_URL", raising=False)
    config_mod.reset_config_cache()
    yield
    config_mod.reset_config_cache()


def test_build_server_ok(monkeypatch):
    monkeypatch.setenv("VRX_API_KEY", "k")
    monkeypatch.setenv("VRX_BASE_URL", "https://x.vicarius.cloud/vicarius-external-data-api")
    config_mod.reset_config_cache()
    from fastmcp import FastMCP

    from vrx_mcp.server import build_server

    mcp = build_server()
    assert isinstance(mcp, FastMCP)


def test_main_exits_2_on_config_error(monkeypatch):
    monkeypatch.delenv("VRX_API_KEY", raising=False)
    config_mod.reset_config_cache()
    from vrx_mcp.server import main

    rc = main(["--transport", "stdio"])
    assert rc == 2


@pytest.mark.parametrize(
    ("headers", "status"),
    [
        ({}, 404),
        ({"Host": "attacker.example"}, 421),
        ({"Origin": "http://attacker.example"}, 403),
    ],
)
def test_http_transport_refuses_foreign_host_and_origin(monkeypatch, headers, status):
    # DNS rebinding: a web page can point its own hostname at 127.0.0.1 and call the tools.
    import fastmcp
    import uvicorn
    from starlette.testclient import TestClient

    from vrx_mcp.server import main

    monkeypatch.setenv("VRX_API_KEY", "k")
    monkeypatch.setenv("VRX_BASE_URL", "https://x.vicarius.cloud/vicarius-external-data-api")
    # The default before fastmcp 4.2.9, which is what Python 3.10 installs.
    monkeypatch.setattr(fastmcp.settings, "http_host_origin_protection", False)
    apps = []

    async def serve(self, sockets=None):
        apps.append(self.config.app)

    monkeypatch.setattr(uvicorn.Server, "serve", serve)
    assert main(["--transport", "http", "--host", "127.0.0.1"]) == 0

    client = TestClient(apps[0], base_url="http://127.0.0.1:8765")
    # An unknown path answers 404 only when the request got past the guard.
    assert client.get("/unknown", headers=headers).status_code == status


@pytest.mark.parametrize(("value", "expected"), [("true", "mode is on"), ("false", "mode is off")])
def test_dotenv_in_working_folder_is_read_and_mode_is_logged(tmp_path, value, expected):
    # A subprocess, because the file is loaded on import.
    (tmp_path / ".env").write_text(
        f"VRX_API_KEY=k\nVRX_BASE_URL=https://x.example\nVRX_READ_ONLY={value}\nLOG_LEVEL=INFO\n"
    )
    env = {k: v for k, v in os.environ.items() if not k.startswith("VRX_") and k != "LOG_LEVEL"}
    done = subprocess.run(
        [sys.executable, "-m", "vrx_mcp.server"],
        cwd=tmp_path,
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=60,
    )
    assert done.returncode == 0, done.stderr
    assert expected in done.stderr
