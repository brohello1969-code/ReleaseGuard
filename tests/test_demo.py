"""The attack demo must show every attack being blocked by the intended check."""

from typer.testing import CliRunner

from releaseguard.cli import app
from releaseguard.client import Status
from releaseguard.demo import run_demo


def test_every_scenario_behaves_as_designed(tmp_path) -> None:
    results = run_demo(tmp_path)
    assert len(results) == 14
    bad = [(r.title, r.result.status, r.result.failed_check, r.result.reason) for r in results]
    assert all(r.ok for r in results), bad
    assert sum(r.result.status is Status.REJECTED for r in results) == 12


def test_demo_cli(tmp_path) -> None:
    result = CliRunner().invoke(app, ["demo", "--workdir", str(tmp_path)])
    assert result.exit_code == 0, result.output
    assert "12 attacks blocked" in result.output
