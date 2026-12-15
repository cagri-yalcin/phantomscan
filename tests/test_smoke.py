"""Smoke tests: package imports and the CLI behaves without touching the network."""

import phantomscan
from phantomscan.cli import EXIT_OK, EXIT_SCOPE, EXIT_UNREACHABLE, main
from phantomscan.http_client import SafeClient
from phantomscan.scope import Scope

import requests

from fakes import FakeResponse, FakeSession


def fake_client(*responses):
    return SafeClient(
        Scope.from_target("http://127.0.0.1:3000"),
        session=FakeSession(*responses),
        delay=0,
    )


def test_version_is_set():
    assert phantomscan.__version__ == "0.1.0"


def test_cli_fetches_target(capsys):
    assert main([], client=fake_client(FakeResponse(200, {"A": "1"}))) == EXIT_OK
    assert "HTTP 200" in capsys.readouterr().out


def test_cli_refuses_external_target(capsys):
    assert main(["--target", "https://demo.owasp-juice.shop"]) == EXIT_SCOPE
    assert "REFUSED" in capsys.readouterr().err


def test_cli_reports_unreachable(capsys):
    assert main([], client=fake_client(requests.ConnectionError())) == EXIT_UNREACHABLE
