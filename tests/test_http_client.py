import pytest
import requests

from phantomscan.http_client import BudgetExceededError, SafeClient
from phantomscan.scope import OutOfScopeError, Scope

from fakes import FakeResponse, FakeSession

TARGET = "http://127.0.0.1:3000"


def make_client(*responses, **kwargs):
    session = FakeSession(*responses)
    kwargs.setdefault("delay", 0)
    client = SafeClient(Scope.from_target(TARGET), session=session, **kwargs)
    return client, session


def test_simple_get():
    client, session = make_client(FakeResponse(200, {"Server": "x"}, b"hello"))
    result = client.fetch("/")
    assert result.ok and result.status == 200
    assert result.body == "hello"
    assert result.headers["Server"] == "x"
    method, url, kwargs = session.calls[0]
    assert (method, url) == ("GET", TARGET + "/")
    assert kwargs["allow_redirects"] is False  # we follow redirects ourselves
    assert kwargs["timeout"] == client.timeout


def test_in_scope_redirect_followed():
    client, session = make_client(
        FakeResponse(302, {"Location": "/home"}),
        FakeResponse(200),
    )
    result = client.fetch("/")
    assert result.status == 200
    assert result.final_url == TARGET + "/home"
    assert result.redirects == [TARGET + "/home"]
    assert len(session.calls) == 2


def test_out_of_scope_redirect_not_followed():
    client, session = make_client(FakeResponse(302, {"Location": "https://evil.example/"}))
    result = client.fetch("/")
    assert result.status == 302
    assert result.blocked_redirect == "https://evil.example/"
    assert len(session.calls) == 1  # evil.example never contacted


def test_redirect_loop_stops():
    loop = [FakeResponse(302, {"Location": "/a"}) for _ in range(4)]
    client, session = make_client(*loop, max_redirects=3)
    result = client.fetch("/")
    assert result.error == "too_many_redirects"
    assert len(session.calls) == 4


def test_timeout_returned_as_error():
    client, _ = make_client(requests.Timeout())
    result = client.fetch("/")
    assert result.error == "timeout"
    assert result.ok is False and result.status is None


def test_connection_error_returned_as_error():
    client, _ = make_client(requests.ConnectionError())
    assert client.fetch("/").error == "connection_error"


def test_budget_enforced():
    client, session = make_client(FakeResponse(200), FakeResponse(200), budget=2)
    client.fetch("/")
    client.fetch("/")
    with pytest.raises(BudgetExceededError):
        client.fetch("/")
    assert len(session.calls) == 2


def test_redirects_count_against_budget():
    client, session = make_client(FakeResponse(302, {"Location": "/b"}), budget=1)
    with pytest.raises(BudgetExceededError):
        client.fetch("/")
    assert len(session.calls) == 1


def test_unsafe_methods_refused():
    client, session = make_client()
    for method in ("POST", "PUT", "DELETE", "PATCH"):
        with pytest.raises(ValueError):
            client.fetch("/", method=method)
    assert session.calls == []


def test_absolute_external_url_refused_before_sending():
    client, session = make_client()
    with pytest.raises(OutOfScopeError):
        client.fetch("https://demo.owasp-juice.shop/")
    assert session.calls == []


def test_body_truncated_in_memory():
    client, _ = make_client(FakeResponse(200, body=b"a" * 200_000))
    assert len(client.fetch("/").body) == 64 * 1024


def test_malformed_body_does_not_crash():
    client, _ = make_client(FakeResponse(200, body=b"\xff\xfe\x00bad", encoding="utf-8"))
    assert client.fetch("/").ok
