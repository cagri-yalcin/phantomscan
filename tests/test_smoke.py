"""Smoke tests: package imports and the CLI behaves without touching the network."""

import phantomscan
from phantomscan.cli import EXIT_OK, EXIT_SCOPE, EXIT_UNREACHABLE, main
from phantomscan.http_client import SafeClient
from phantomscan.scope import Scope

import requests

from fakes import FakeResponse, FakeSession


def fake_client(*responses, default=None):
    return SafeClient(
        Scope.from_target("http://127.0.0.1:3000"),
        session=FakeSession(*responses, default=default),
        delay=0,
    )


def test_version_is_set():
    assert phantomscan.__version__ == "0.2.0"


def test_cli_runs_full_scan_and_writes_reports(capsys, tmp_path):
    page = FakeResponse(200, {"Content-Type": "text/html"})
    assert main(["--out", str(tmp_path)], client=fake_client(default=page)) == EXIT_OK
    out = capsys.readouterr().out
    assert "Summary:" in out and "PS-HDR-001" in out
    assert (tmp_path / "report.json").exists() and (tmp_path / "report.html").exists()


def test_cli_refuses_external_target(capsys):
    assert main(["--target", "https://demo.owasp-juice.shop"]) == EXIT_SCOPE
    assert "REFUSED" in capsys.readouterr().err


def test_cli_reports_unreachable(capsys):
    assert main([], client=fake_client(requests.ConnectionError())) == EXIT_UNREACHABLE
