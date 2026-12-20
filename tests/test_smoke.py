"""Smoke tests for the project scaffold."""

import importlib

from typer.testing import CliRunner

import releaseguard
from releaseguard.cli import app


def test_version_is_set() -> None:
    assert releaseguard.__version__ == "0.1.0"


def test_subpackages_import() -> None:
    for name in ("crypto", "pki", "keystore", "server", "client"):
        importlib.import_module(f"releaseguard.{name}")


def test_cli_version() -> None:
    result = CliRunner().invoke(app, ["version"])
    assert result.exit_code == 0
    assert releaseguard.__version__ in result.output
