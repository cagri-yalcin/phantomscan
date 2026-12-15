from phantomscan.redact import MAX_EVIDENCE_CHARS, header_evidence, redact, redact_cookie


def test_jwt_masked():
    jwt = "eyJhbGciOiJSUzI1NiJ9.eyJzdGF0dXMiOiJzdWNjZXNzIn0.c2lnbmF0dXJl"
    assert "eyJ" not in redact(f"token is {jwt}")


def test_email_masked():
    assert "admin@juice-sh.op" not in redact("user admin@juice-sh.op logged in")


def test_password_param_masked():
    out = redact("GET /login?email=x&password=hunter2")
    assert "hunter2" not in out


def test_bearer_masked():
    assert "abc.def" not in redact("Authorization: Bearer abc.def")


def test_plain_text_unchanged():
    assert redact("X-Frame-Options: SAMEORIGIN") == "X-Frame-Options: SAMEORIGIN"


def test_truncated():
    assert len(redact("a" * 1000)) == MAX_EVIDENCE_CHARS


def test_empty():
    assert redact("") == ""


def test_cookie_keeps_name_and_flags_drops_value():
    out = redact_cookie("language=en-secret; Path=/; HttpOnly; SameSite=Lax")
    assert out.startswith("language=[REDACTED]")
    assert "en-secret" not in out
    assert "HttpOnly" in out and "SameSite=Lax" in out


def test_secret_headers_hidden():
    assert header_evidence("Authorization", "Basic dXNlcjpwYXNz") == "Authorization: [REDACTED]"
    assert "abc" not in header_evidence("Set-Cookie", "token=abc; Secure")
    assert header_evidence("Server", "nginx") == "Server: nginx"
