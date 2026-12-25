import re
from pathlib import Path

import vrx_mcp


def test_version_matches_pyproject():
    text = (Path(__file__).parents[1] / "pyproject.toml").read_text(encoding="utf-8")
    assert vrx_mcp.__version__ == re.search(r'^version = "(.+)"$', text, re.M).group(1)
