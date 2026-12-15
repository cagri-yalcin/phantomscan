import pytest

from phantomscan.scope import OutOfScopeError, Scope

TARGET = "http://127.0.0.1:3000"


@pytest.fixture
def scope():
    return Scope.from_target(TARGET)


# --- positive: these must be accepted -------------------------------------

@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1:3000",
        "http://127.0.0.1:3000/",
        "http://127.0.0.1:3000/rest/products/search?q=apple",
        "HTTP://127.0.0.1:3000/#/login",
    ],
)
def test_in_scope_urls_accepted(scope, url):
    assert scope.check(url) == url


def test_localhost_target_accepted():
    assert Scope.from_target("http://localhost:3000").origin == "http://localhost:3000"


# --- negative: external / tricky URLs must be refused ------------------------

@pytest.mark.parametrize(
    "url",
    [
        "https://demo.owasp-juice.shop/",          # public demo - explicitly forbidden
        "http://example.com/",                    # external host
        "http://192.168.1.222:3000/",             # own LAN IP, still out of scope
        "http://127.0.0.1:8080/",                 # same host, different port
        "https://127.0.0.1:3000/",                # same host, different scheme
        "http://127.0.0.1@evil.example:3000/",    # userinfo trick: real host is evil
        "http://user:pass@127.0.0.1:3000/",       # credentials in URL
        "http://127.1:3000/",                     # alternative loopback spelling
        "http://2130706433:3000/",                # decimal IP
        "http://0x7f.0.0.1:3000/",                # hex IP
        "http://[::1]:3000/",                     # IPv6 loopback, not in allow-list
        "http://127.0.0.1.evil.example:3000/",    # look-alike domain
        "http://127.0.0.1:3000\\@evil.example/",  # backslash parser confusion
        "ftp://127.0.0.1:3000/",                  # non-HTTP scheme
        "file:///etc/passwd",
        "//127.0.0.1:3000/",                      # scheme-relative
        "127.0.0.1:3000",                         # no scheme
        "http://127.0.0.1:99999/",                # invalid port
        "",
    ],
)
def test_out_of_scope_urls_refused(scope, url):
    with pytest.raises(OutOfScopeError):
        scope.check(url)
    assert scope.is_in_scope(url) is False


def test_external_target_refused_at_startup():
    with pytest.raises(OutOfScopeError):
        Scope.from_target("https://demo.owasp-juice.shop")


# --- redirect resolution ----------------------------------------------------

def test_relative_redirect_resolved_in_scope(scope):
    assert scope.resolve(TARGET + "/a/b", "/login") == TARGET + "/login"
    assert scope.resolve(TARGET + "/a/b", "c") == TARGET + "/a/c"


@pytest.mark.parametrize(
    "location",
    ["https://evil.example/", "//evil.example/path", "http://127.0.0.1:4000/"],
)
def test_redirect_out_of_scope_refused(scope, location):
    with pytest.raises(OutOfScopeError):
        scope.resolve(TARGET + "/", location)
