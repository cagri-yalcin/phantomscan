# Module: Active probes (R2)
# Author: cagri-yalcin
#
# Probes send their own single, harmless, read-only request:
#   * CORS reflection: one GET with a made-up Origin header
#   * Error disclosure: one GET to a path that does not exist
# No payloads, no parameters fuzzing, no state changes.

from __future__ import annotations

import re

from phantomscan.checks.base import CheckInfo
from phantomscan.findings import Confidence, Severity, Status
from phantomscan.http_client import SafeClient

# ".invalid" is reserved (RFC 2606) - it can never belong to a real site.
PROBE_ORIGIN = "http://phantomscan-probe.invalid"
CORS_PATH = "/rest/admin/application-version"
ERROR_PATH = "/rest/phantomscan-nonexistent-probe"

CORS_REFLECT = CheckInfo(
    "PS-CORS-002", "CORS origin reflection",
    ["https://portswigger.net/web-security/cors"],
)
ERROR_LEAK = CheckInfo(
    "PS-ERR-001", "Verbose error / stack trace disclosure",
    ["https://owasp.org/www-community/Improper_Error_Handling"],
)

STACK_PATTERNS = [
    re.compile(r"\bat [\w.<>$\[\] ]+ \([^)]*:\d+:\d+\)"),  # Node.js stack frame
    re.compile(r"[\\/]node_modules[\\/]"),
    re.compile(r"Traceback \(most recent call last\)"),  # Python
    re.compile(r"\bat [\w.$]+\([\w]+\.java:\d+\)"),  # Java
]


def probe_cors_reflection(client: SafeClient) -> list:
    r = client.fetch(CORS_PATH, extra_headers={"Origin": PROBE_ORIGIN})
    if not r.ok:
        return [CORS_REFLECT.inconclusive(r.url, f"request failed: {r.error}")]
    acao = r.headers.get("Access-Control-Allow-Origin", "")
    acac = r.headers.get("Access-Control-Allow-Credentials", "").lower() == "true"
    evidence = f"Origin sent: {PROBE_ORIGIN}; ACAO: {acao or '(absent)'}; ACAC: {acac}"
    if acao.strip() == PROBE_ORIGIN:
        return [CORS_REFLECT.finding(
            Status.FAIL, r.final_url, evidence=evidence,
            rationale=("The server echoes back an arbitrary Origin, so any website is trusted."
                       + (" With Allow-Credentials: true a malicious site can read authenticated "
                          "responses using the victim's cookies." if acac else
                          " Credentials are not allowed, so cookies are not sent.")),
            remediation="Validate Origin against a fixed allow-list; never reflect it blindly.",
            severity=Severity.HIGH if acac else Severity.MEDIUM,
        )]
    if acao.strip() == "*":
        # Wildcard is covered by PS-CORS-001; not a reflection.
        return [CORS_REFLECT.finding(Status.PASS, r.final_url, evidence=evidence,
                                     rationale="Origin is not reflected (wildcard reported separately by PS-CORS-001).")]
    return [CORS_REFLECT.finding(Status.PASS, r.final_url, evidence=evidence,
                                 rationale="An untrusted Origin is not echoed back.")]


def probe_error_disclosure(client: SafeClient) -> list:
    r = client.fetch(ERROR_PATH)
    if not r.ok:
        return [ERROR_LEAK.inconclusive(r.url, f"request failed: {r.error}")]
    hits = [m.group(0) for p in STACK_PATTERNS if (m := p.search(r.body))]
    if hits:
        return [ERROR_LEAK.finding(
            Status.FAIL, r.final_url,
            evidence=f"HTTP {r.status}; stack trace fragment: {hits[0]}",
            rationale=("Error responses reveal internal file paths and framework details, helping an "
                       "attacker map the application. Information disclosure - no direct impact."),
            remediation="Return a generic error page in production; log details server-side only.",
            severity=Severity.MEDIUM,
            confidence=Confidence.HIGH if len(hits) > 1 else Confidence.MEDIUM,
        )]
    return [ERROR_LEAK.finding(Status.PASS, r.final_url, evidence=f"HTTP {r.status}; no stack trace patterns",
                               rationale="The error response does not expose internal details.")]


PROBES = (
    (CORS_REFLECT, probe_cors_reflection),
    (ERROR_LEAK, probe_error_disclosure),
)
