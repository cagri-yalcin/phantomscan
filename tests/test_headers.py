"""Positive/negative tests for passive header checks, on synthetic responses."""

import pytest
from requests.structures import CaseInsensitiveDict

from phantomscan.checks import headers as h
from phantomscan.checks.base import split_set_cookie
from phantomscan.findings import Confidence, Severity, Status
from phantomscan.http_client import FetchResult

URL = "http://127.0.0.1:3000/"
HTML = {"Content-Type": "text/html; charset=UTF-8"}
JSON = {"Content-Type": "application/json"}


def statuses(findings):
    return [f.status for f in findings]


def resp(headers=None, url=URL, body=""):
    return FetchResult(url=url, final_url=url, status=200,
                       headers=CaseInsensitiveDict(headers or {}), body=body)


def only(findings):
    assert len(findings) == 1, findings
    return findings[0]


# --- CSP ---------------------------------------------------------------------

def test_csp_missing_fails():
    f = only(h.check_csp(resp(HTML)))
    assert f.status is Status.FAIL and f.severity is Severity.MEDIUM
    assert "not exploitable on its own" in f.rationale  # R2 principle stated


def test_csp_strict_passes():
    f = only(h.check_csp(resp({**HTML, "Content-Security-Policy": "default-src 'self'; script-src 'self'"})))
    assert f.status is Status.PASS


@pytest.mark.parametrize("policy", ["script-src 'self' 'unsafe-inline'", "default-src *", "script-src https:"])
def test_csp_weak_fails(policy):
    f = only(h.check_csp(resp({**HTML, "Content-Security-Policy": policy})))
    assert f.status is Status.FAIL and f.severity is Severity.LOW


def test_csp_without_script_restriction_fails():
    f = only(h.check_csp(resp({**HTML, "Content-Security-Policy": "img-src 'self'"})))
    assert f.status is Status.FAIL


def test_csp_report_only_noted():
    f = only(h.check_csp(resp({**HTML, "Content-Security-Policy-Report-Only": "default-src 'self'"})))
    assert f.status is Status.FAIL and "Report-Only" in f.evidence


def test_csp_not_applicable_on_json():  # false-positive control
    assert statuses(h.check_csp(resp(JSON))) == [Status.NOT_APPLICABLE]


# --- framing -----------------------------------------------------------------

@pytest.mark.parametrize("value", ["DENY", "sameorigin"])
def test_xfo_passes(value):
    assert only(h.check_framing(resp({**HTML, "X-Frame-Options": value}))).status is Status.PASS


def test_frame_ancestors_passes_without_xfo():
    f = only(h.check_framing(resp({**HTML, "Content-Security-Policy": "frame-ancestors 'none'"})))
    assert f.status is Status.PASS


def test_framing_missing_fails():
    f = only(h.check_framing(resp(HTML)))
    assert f.status is Status.FAIL and f.severity is Severity.MEDIUM


def test_xfo_allow_from_fails_low():
    f = only(h.check_framing(resp({**HTML, "X-Frame-Options": "ALLOW-FROM http://a"})))
    assert f.status is Status.FAIL and f.severity is Severity.LOW


def test_framing_not_applicable_on_json():
    assert statuses(h.check_framing(resp(JSON))) == [Status.NOT_APPLICABLE]


# --- nosniff -----------------------------------------------------------------

def test_nosniff_passes():
    assert only(h.check_nosniff(resp({"X-Content-Type-Options": "nosniff"}))).status is Status.PASS


def test_nosniff_missing_fails():
    assert only(h.check_nosniff(resp())).status is Status.FAIL


# --- HSTS --------------------------------------------------------------------

def test_hsts_on_http_is_inconclusive_not_fail():  # false-positive control
    f = only(h.check_hsts(resp(HTML)))
    assert f.status is Status.INCONCLUSIVE


def test_hsts_good_on_https():
    r = resp({"Strict-Transport-Security": "max-age=31536000"}, url="https://127.0.0.1:3000/")
    assert only(h.check_hsts(r)).status is Status.PASS


def test_hsts_short_on_https_fails():
    r = resp({"Strict-Transport-Security": "max-age=60"}, url="https://127.0.0.1:3000/")
    assert only(h.check_hsts(r)).status is Status.FAIL


# --- Referrer / Permissions ----------------------------------------------------

def test_referrer_missing_low_confidence():
    f = only(h.check_referrer(resp(HTML)))
    assert f.status is Status.FAIL and f.confidence is Confidence.LOW


def test_referrer_weak_fails_and_strict_passes():
    assert only(h.check_referrer(resp({**HTML, "Referrer-Policy": "unsafe-url"}))).status is Status.FAIL
    assert only(h.check_referrer(resp({**HTML, "Referrer-Policy": "no-referrer"}))).status is Status.PASS


def test_permissions_legacy_feature_policy_noted():
    f = only(h.check_permissions(resp({**HTML, "Feature-Policy": "payment 'self'"})))
    assert f.status is Status.FAIL and "deprecated" in f.rationale


def test_permissions_complete_passes():
    policy = "camera=(), microphone=(), geolocation=()"
    f = only(h.check_permissions(resp({**HTML, "Permissions-Policy": policy})))
    assert f.status is Status.PASS


def test_permissions_present_but_incomplete_fails():
    # Real Juice Shop 20.5.0 value - presence alone must not count as PASS.
    f = only(h.check_permissions(resp({**HTML, "Permissions-Policy": "payment=(self)"})))
    assert f.status is Status.FAIL
    assert "camera" in f.rationale


# --- CORS wildcard -------------------------------------------------------------

def test_cors_wildcard_fails():
    f = only(h.check_cors_wildcard(resp({"Access-Control-Allow-Origin": "*"})))
    assert f.status is Status.FAIL and f.confidence is Confidence.MEDIUM


def test_cors_specific_origin_passes():
    f = only(h.check_cors_wildcard(resp({"Access-Control-Allow-Origin": "http://127.0.0.1:3000"})))
    assert f.status is Status.PASS


def test_no_cors_header_is_explicitly_not_applicable():
    [f] = h.check_cors_wildcard(resp())
    assert f.status is Status.NOT_APPLICABLE and "Access-Control-Allow-Origin" in f.evidence


# --- version disclosure ----------------------------------------------------------

def test_version_disclosed_fails_low():
    f = only(h.check_version_disclosure(resp({"X-Powered-By": "Express 4.17.1"})))
    assert f.status is Status.FAIL and f.severity is Severity.LOW


def test_product_without_version_is_info():
    f = only(h.check_version_disclosure(resp({"Server": "nginx"})))
    assert f.status is Status.FAIL and f.severity is Severity.INFO


def test_no_disclosure_passes():
    assert only(h.check_version_disclosure(resp())).status is Status.PASS


# --- cookies ---------------------------------------------------------------------

def test_cookie_missing_flags_fails_and_value_hidden():
    f = only(h.check_cookies(resp({"Set-Cookie": "token=SECRETVALUE; Path=/"})))
    assert f.status is Status.FAIL
    assert "SECRETVALUE" not in f.evidence
    assert "HttpOnly" in f.rationale and "SameSite" in f.rationale


def test_cookie_secure_not_required_on_http():
    f = only(h.check_cookies(resp({"Set-Cookie": "a=1; HttpOnly; SameSite=Lax"})))
    assert f.status is Status.PASS


def test_cookie_secure_required_on_https():
    r = resp({"Set-Cookie": "a=1; HttpOnly; SameSite=Lax"}, url="https://127.0.0.1:3000/")
    assert only(h.check_cookies(r)).status is Status.FAIL


def test_multiple_cookies_with_expires_comma():
    raw = "a=1; Expires=Wed, 21 Oct 2026 07:28:00 GMT; HttpOnly; SameSite=Lax, b=2; Path=/"
    assert len(split_set_cookie(raw)) == 2
    results = h.check_cookies(resp({"Set-Cookie": raw}))
    assert [f.status for f in results] == [Status.PASS, Status.FAIL]


def test_no_cookies_is_explicitly_not_applicable():
    [f] = h.check_cookies(resp())
    assert f.status is Status.NOT_APPLICABLE and f.severity.value == "info"


# --- robustness ------------------------------------------------------------------

@pytest.mark.parametrize("_info,check", h.PAGE_CHECKS)
def test_checks_survive_empty_and_garbage_headers(_info, check):
    for headers in ({}, {"Content-Type": "text/html", "Content-Security-Policy": ";;;",
                         "X-Frame-Options": "", "Set-Cookie": "=;;", "Strict-Transport-Security": "junk"}):
        check(resp(headers))  # must not raise
