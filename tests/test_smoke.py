"""Smoke test: package imports and the CLI runs without touching the network."""

import phantomscan
from phantomscan.cli import main


def test_version_is_set():
    assert phantomscan.__version__ == "0.1.0"


def test_cli_runs(capsys):
    assert main([]) == 0
    assert "phantomscan" in capsys.readouterr().out
