# Module: Scan engine
# Author: cagri-yalcin
#
# Fetches a small fixed set of in-scope pages, runs every passive check on
# each response, then runs the active probes. Any failure turns into an
# INCONCLUSIVE finding instead of stopping the scan.

from __future__ import annotations

import json
import re

from phantomscan.checks.base import CheckInfo
from phantomscan.checks.headers import PAGE_CHECKS
from phantomscan.checks.probes import PROBES
from phantomscan.findings import FindingSet, Status
from phantomscan.http_client import BudgetExceededError, SafeClient

# Main HTML document + one JSON API endpoint (different header expectations).
VERSION_PATH = "/rest/admin/application-version"
DEFAULT_PATHS = ("/", VERSION_PATH)
_VERSION_RE = re.compile(r"^\d+(\.\d+){1,3}([-+][0-9A-Za-z.-]{1,20})?$")


def parse_target_version(body: str) -> str | None:
    """Juice Shop answers {"version":"20.5.0"}; anything else -> None (never guessed)."""
    try:
        value = json.loads(body).get("version")
    except (ValueError, AttributeError):
        return None
    return value if isinstance(value, str) and _VERSION_RE.match(value) else None

SCOPE_REDIRECT = CheckInfo("PS-SCOPE-001", "Redirect to out-of-scope location",
                           not_applicable="No redirect left the lab scope.")

# Every check the tool knows about - used by the report to show coverage.
ALL_CHECKS = tuple(info for info, _ in PAGE_CHECKS) + tuple(info for info, _ in PROBES) + (SCOPE_REDIRECT,)


def run_scan(client: SafeClient, paths=DEFAULT_PATHS) -> FindingSet:
    findings = FindingSet()
    redirect_blocked = False
    pages_answered = 0

    for path in paths:
        try:
            result = client.fetch(path)
        except BudgetExceededError as exc:
            findings.extend(info.inconclusive(path, str(exc)) for info, _ in PAGE_CHECKS)
            continue

        if result.ok:
            pages_answered += 1
            if path == VERSION_PATH and (version := parse_target_version(result.body)):
                findings.observed["target_version"] = version
        if not result.ok:
            reason = f"request failed: {result.error}"
            findings.extend(info.inconclusive(result.url, reason) for info, _ in PAGE_CHECKS)
            continue

        if result.blocked_redirect:
            redirect_blocked = True
            findings.add(SCOPE_REDIRECT.finding(
                Status.INCONCLUSIVE, result.url,
                evidence=f"HTTP {result.status} Location: {result.blocked_redirect}",
                rationale="Redirect leaves the lab scope, so it was not followed or analysed.",
            ))

        for _info, check in PAGE_CHECKS:
            findings.extend(check(result))

    for info, probe in PROBES:
        try:
            findings.extend(probe(client))
        except BudgetExceededError as exc:
            findings.add(info.inconclusive(client.scope.origin, str(exc)))

    if redirect_blocked:
        pass  # already reported as INCONCLUSIVE above
    elif pages_answered:
        findings.add(SCOPE_REDIRECT.not_applicable_finding(client.scope.origin + "/"))
    else:
        findings.add(SCOPE_REDIRECT.inconclusive(client.scope.origin + "/", "no page answered, redirects unknown"))

    return findings
