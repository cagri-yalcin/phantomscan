# Module: Response / security header analysis (R2)
# Author: cagri-yalcin
#
# Passive checks: they only read a response that was already fetched.
# Each returns a list of Findings, or [] when the check does not apply to
# this kind of response (e.g. CSP on a JSON API response). Skipping
# non-applicable responses is deliberate false-positive reduction.
#
# Principle (challenge rule R2): a missing header is NOT by itself an
# exploitable vulnerability. Rationales say what the header protects against
# and what an attacker would still need.

from __future__ import annotations

import re

from phantomscan.checks.base import (
    CheckInfo,
    is_html,
    is_https,
    parse_csp,
    split_set_cookie,
)
from phantomscan.findings import Confidence, Severity, Status
from phantomscan.http_client import FetchResult
from phantomscan.redact import header_evidence, redact_cookie

OWASP_HEADERS = "https://owasp.org/www-project-secure-headers/"
MDN = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/"

HTML_ONLY = "Only applies to HTML documents; no HTML response observed."

CSP = CheckInfo("PS-HDR-001", "Content-Security-Policy", [OWASP_HEADERS, MDN + "Content-Security-Policy"],
                not_applicable=HTML_ONLY)
FRAMING = CheckInfo("PS-HDR-002", "Clickjacking protection", [OWASP_HEADERS, MDN + "X-Frame-Options"],
                not_applicable=HTML_ONLY)
NOSNIFF = CheckInfo("PS-HDR-003", "X-Content-Type-Options", [OWASP_HEADERS, MDN + "X-Content-Type-Options"])
HSTS = CheckInfo("PS-HDR-004", "Strict-Transport-Security", [OWASP_HEADERS, MDN + "Strict-Transport-Security"])
REFERRER = CheckInfo("PS-HDR-005", "Referrer-Policy", [OWASP_HEADERS, MDN + "Referrer-Policy"],
                not_applicable=HTML_ONLY)
PERMISSIONS = CheckInfo("PS-HDR-006", "Permissions-Policy", [OWASP_HEADERS, MDN + "Permissions-Policy"],
                not_applicable=HTML_ONLY)
CORS_WILDCARD = CheckInfo("PS-CORS-001", "CORS wildcard origin", [MDN + "Access-Control-Allow-Origin"],
                          not_applicable="No Access-Control-Allow-Origin header on scanned responses.")
VERSION_LEAK = CheckInfo("PS-INFO-001", "Technology/version disclosure in headers", [OWASP_HEADERS])
COOKIES = CheckInfo("PS-CKE-001", "Cookie security attributes", [MDN + "Set-Cookie"],
                    not_applicable="No Set-Cookie header on scanned responses (cookies may be set by client-side script).")

UNSAFE_CSP_TOKENS = ("'unsafe-inline'", "'unsafe-eval'", "*", "data:", "http:", "https:")
WEAK_REFERRER = {"unsafe-url", "no-referrer-when-downgrade"}
DISCLOSURE_HEADERS = ("Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version", "X-Generator")
HSTS_MIN_AGE = 15_552_000  # 180 days


def check_csp(r: FetchResult) -> list:
    if not is_html(r):
        return [CSP.not_applicable_finding(r.final_url)]
    value = r.headers.get("Content-Security-Policy")
    if not value:
        report_only = r.headers.get("Content-Security-Policy-Report-Only")
        return [CSP.finding(
            Status.FAIL, r.final_url,
            evidence=("Content-Security-Policy: (absent); Report-Only present"
                      if report_only else "Content-Security-Policy: (absent)"),
            rationale=("Without CSP the browser has no second line of defence if an XSS "
                       "injection exists: injected scripts run with full page privileges. "
                       "A missing CSP is not exploitable on its own - it raises the impact "
                       "of other bugs."),
            remediation="Send an enforcing CSP, starting with default-src 'self' and tightening script-src.",
            severity=Severity.MEDIUM,
        )]

    directives = parse_csp(value)
    script_sources = directives.get("script-src", directives.get("default-src"))
    if script_sources is None:
        return [CSP.finding(
            Status.FAIL, r.final_url, evidence=header_evidence("Content-Security-Policy", value),
            rationale="CSP is present but restricts neither script-src nor default-src, so it does not limit script execution.",
            remediation="Add default-src 'self' (or an explicit script-src).",
            severity=Severity.MEDIUM,
        )]
    weak = [t for t in script_sources if t in UNSAFE_CSP_TOKENS]
    if weak:
        return [CSP.finding(
            Status.FAIL, r.final_url, evidence=header_evidence("Content-Security-Policy", value),
            rationale=f"Script sources include {', '.join(weak)}, which largely defeats CSP's XSS mitigation.",
            remediation="Remove unsafe tokens; use nonces or hashes for required inline scripts.",
            severity=Severity.LOW, confidence=Confidence.MEDIUM,
        )]
    return [CSP.finding(Status.PASS, r.final_url, evidence=header_evidence("Content-Security-Policy", value),
                        rationale="An enforcing CSP restricts script sources.")]


def check_framing(r: FetchResult) -> list:
    if not is_html(r):
        return [FRAMING.not_applicable_finding(r.final_url)]
    csp = parse_csp(r.headers.get("Content-Security-Policy", ""))
    xfo = r.headers.get("X-Frame-Options", "").strip().upper()
    if "frame-ancestors" in csp:
        return [FRAMING.finding(Status.PASS, r.final_url,
                                evidence=f"CSP frame-ancestors {' '.join(csp['frame-ancestors'])}",
                                rationale="CSP frame-ancestors controls who may embed the page.")]
    if xfo in ("DENY", "SAMEORIGIN"):
        return [FRAMING.finding(Status.PASS, r.final_url, evidence=f"X-Frame-Options: {xfo}",
                                rationale="Other origins cannot embed the page in a frame.")]
    return [FRAMING.finding(
        Status.FAIL, r.final_url,
        evidence=f"X-Frame-Options: {xfo or '(absent)'}; CSP frame-ancestors: (absent)",
        rationale=("Another site could load this page in an invisible frame and trick users into "
                   "clicking (clickjacking). Real impact needs a state-changing action a victim "
                   "can be lured to click."),
        remediation="Send X-Frame-Options: DENY (or SAMEORIGIN) and/or CSP frame-ancestors 'self'.",
        severity=Severity.MEDIUM if not xfo else Severity.LOW,
    )]


def check_nosniff(r: FetchResult) -> list:
    value = r.headers.get("X-Content-Type-Options", "")
    if value.strip().lower() == "nosniff":
        return [NOSNIFF.finding(Status.PASS, r.final_url, evidence="X-Content-Type-Options: nosniff",
                                rationale="Browsers will not MIME-sniff responses into executable types.")]
    return [NOSNIFF.finding(
        Status.FAIL, r.final_url, evidence=f"X-Content-Type-Options: {value or '(absent)'}",
        rationale=("Browsers may guess the content type, so an uploaded or reflected file could be "
                   "executed as script. Needs attacker-controlled content to matter."),
        remediation="Send X-Content-Type-Options: nosniff on all responses.",
        severity=Severity.LOW,
    )]


def check_hsts(r: FetchResult) -> list:
    if not is_https(r):
        # Not a FAIL: browsers ignore HSTS on plain HTTP, and the lab target is
        # HTTP-only by design. Reporting it as missing would be a false positive.
        return [HSTS.inconclusive(r.final_url,
                                  "Target served over plain HTTP; HSTS is only honoured over HTTPS.")]
    value = r.headers.get("Strict-Transport-Security", "")
    match = re.search(r"max-age\s*=\s*(\d+)", value, re.I)
    if match and int(match.group(1)) >= HSTS_MIN_AGE:
        return [HSTS.finding(Status.PASS, r.final_url, evidence=f"Strict-Transport-Security: {value}",
                             rationale="Browsers will refuse plain-HTTP connections for the configured period.")]
    return [HSTS.finding(
        Status.FAIL, r.final_url, evidence=f"Strict-Transport-Security: {value or '(absent)'}",
        rationale="Without a long-lived HSTS policy a network attacker can downgrade users to HTTP.",
        remediation=f"Send Strict-Transport-Security: max-age={HSTS_MIN_AGE}; includeSubDomains",
        severity=Severity.MEDIUM,
    )]


def check_referrer(r: FetchResult) -> list:
    if not is_html(r):
        return [REFERRER.not_applicable_finding(r.final_url)]
    value = r.headers.get("Referrer-Policy", "").strip().lower()
    if not value:
        return [REFERRER.finding(
            Status.FAIL, r.final_url, evidence="Referrer-Policy: (absent)",
            rationale=("Modern browsers default to strict-origin-when-cross-origin, which already "
                       "limits leakage, so impact is low; the policy is just not explicit."),
            remediation="Send Referrer-Policy: strict-origin-when-cross-origin (or no-referrer).",
            severity=Severity.LOW, confidence=Confidence.LOW,
        )]
    if value in WEAK_REFERRER:
        return [REFERRER.finding(
            Status.FAIL, r.final_url, evidence=f"Referrer-Policy: {value}",
            rationale="Full URLs (including paths and query strings) are sent to other sites.",
            remediation="Use strict-origin-when-cross-origin or no-referrer.",
            severity=Severity.LOW,
        )]
    return [REFERRER.finding(Status.PASS, r.final_url, evidence=f"Referrer-Policy: {value}",
                             rationale="Referrer information sent to other sites is limited.")]


SENSITIVE_FEATURES = ("camera", "microphone", "geolocation")


def check_permissions(r: FetchResult) -> list:
    if not is_html(r):
        return [PERMISSIONS.not_applicable_finding(r.final_url)]
    value = r.headers.get("Permissions-Policy")
    if value:
        declared = {part.split("=", 1)[0].strip().lower() for part in value.split(",")}
        open_features = [f for f in SENSITIVE_FEATURES if f not in declared]
        if not open_features:
            return [PERMISSIONS.finding(Status.PASS, r.final_url, evidence=header_evidence("Permissions-Policy", value),
                                        rationale="Sensitive browser features are explicitly restricted.")]
        # Present but incomplete: a presence-only check would wrongly PASS this.
        return [PERMISSIONS.finding(
            Status.FAIL, r.final_url, evidence=header_evidence("Permissions-Policy", value),
            rationale=(f"Header is present but does not restrict {', '.join(open_features)}; those "
                       "features keep the browser default. Hardening only - not exploitable on its own."),
            remediation="Add e.g. camera=(), microphone=(), geolocation=() to the policy.",
            severity=Severity.LOW, confidence=Confidence.MEDIUM,
        )]
    legacy = r.headers.get("Feature-Policy")
    return [PERMISSIONS.finding(
        Status.FAIL, r.final_url,
        evidence=(f"Permissions-Policy: (absent); legacy {header_evidence('Feature-Policy', legacy)}"
                  if legacy else "Permissions-Policy: (absent)"),
        rationale=("Hardening only: limits what injected or embedded code may use (camera, "
                   "geolocation, payment). Not exploitable on its own."
                   + (" Feature-Policy is deprecated and ignored by current browsers." if legacy else "")),
        remediation="Send Permissions-Policy, e.g. camera=(), microphone=(), geolocation=().",
        severity=Severity.LOW, confidence=Confidence.MEDIUM,
    )]


def check_cors_wildcard(r: FetchResult) -> list:
    acao = r.headers.get("Access-Control-Allow-Origin")
    if acao is None:
        return [CORS_WILDCARD.not_applicable_finding(r.final_url)]  # no CORS policy here
    if acao.strip() != "*":
        return [CORS_WILDCARD.finding(Status.PASS, r.final_url,
                                      evidence=f"Access-Control-Allow-Origin: {acao}",
                                      rationale="CORS is not open to every origin.")]
    return [CORS_WILDCARD.finding(
        Status.FAIL, r.final_url, evidence="Access-Control-Allow-Origin: *",
        rationale=("Any website can read this response from a visitor's browser. Browsers do not "
                   "send cookies with wildcard CORS, so impact depends on whether sensitive data "
                   "is returned WITHOUT authentication (or via a bearer token the page reads)."),
        remediation="Return an explicit allow-list of trusted origins instead of *.",
        severity=Severity.LOW, confidence=Confidence.MEDIUM,
    )]


def check_version_disclosure(r: FetchResult) -> list:
    leaks = [header_evidence(h, r.headers[h]) for h in DISCLOSURE_HEADERS if h in r.headers]
    if not leaks:
        return [VERSION_LEAK.finding(Status.PASS, r.final_url, evidence="No Server/X-Powered-By style headers",
                                     rationale="Response headers do not advertise the technology stack.")]
    has_version = any(re.search(r"\d+\.\d+", e) for e in leaks)
    return [VERSION_LEAK.finding(
        Status.FAIL, r.final_url, evidence="; ".join(leaks),
        rationale=("Revealing the stack" + (" and exact version" if has_version else "") +
                   " helps an attacker pick known exploits. Information only - no direct impact."),
        remediation="Remove or genericise these headers (e.g. app.disable('x-powered-by') in Express).",
        severity=Severity.LOW if has_version else Severity.INFO,
    )]


def check_cookies(r: FetchResult) -> list:
    raw = r.headers.get("Set-Cookie")
    if not raw:
        return [COOKIES.not_applicable_finding(r.final_url)]  # no cookie set on this response
    findings = []
    for cookie in split_set_cookie(raw):
        name = cookie.split("=", 1)[0].strip()
        attrs = {a.strip().split("=", 1)[0].lower() for a in cookie.split(";")[1:]}
        missing = []
        if "httponly" not in attrs:
            missing.append("HttpOnly")
        if "samesite" not in attrs:
            missing.append("SameSite")
        if is_https(r) and "secure" not in attrs:
            missing.append("Secure")
        info = COOKIES.finding
        title = f"Cookie security attributes ({name})"
        if not missing:
            findings.append(info(Status.PASS, r.final_url, evidence=redact_cookie(cookie),
                                 rationale="Cookie carries the expected protective attributes.", title=title))
            continue
        findings.append(info(
            Status.FAIL, r.final_url, evidence=redact_cookie(cookie), title=title,
            rationale=(f"Missing {', '.join(missing)}. Without HttpOnly, script (e.g. via XSS) can read "
                       "the cookie; without SameSite it is sent on some cross-site requests. Some cookies "
                       "(e.g. UI language) are meant to be script-readable - judge by what the cookie holds."
                       + ("" if is_https(r) else " Secure not evaluated: target uses plain HTTP.")),
            remediation=f"Set {', '.join(missing)} on cookies that carry session or security data.",
            severity=Severity.LOW,
            confidence=Confidence.MEDIUM,  # we cannot see what the value is used for
        ))
    return findings


PAGE_CHECKS = (
    (CSP, check_csp),
    (FRAMING, check_framing),
    (NOSNIFF, check_nosniff),
    (HSTS, check_hsts),
    (REFERRER, check_referrer),
    (PERMISSIONS, check_permissions),
    (CORS_WILDCARD, check_cors_wildcard),
    (VERSION_LEAK, check_version_disclosure),
    (COOKIES, check_cookies),
)
