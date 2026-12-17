import json

import pytest

from phantomscan.findings import Confidence, Finding, FindingSet, Severity, Status


def make(**overrides):
    data = dict(
        check_id="PS-TEST-001",
        title="Test check",
        status=Status.FAIL,
        url="http://127.0.0.1:3000/",
        evidence="X-Frame-Options: (absent)",
        rationale="because",
        remediation="fix it",
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
    )
    data.update(overrides)
    return Finding(**data)


def test_required_fields_present():
    d = make().to_dict()
    for key in ("check_id", "timestamp", "evidence", "confidence", "rationale", "remediation"):
        assert d[key]
    assert d["timestamp"].endswith("+00:00")  # UTC


def test_serialisable_to_json():
    json.dumps(make().to_dict())  # must not raise


def test_strings_accepted_for_enums():
    f = make(status="fail", severity="low", confidence="medium")
    assert f.status is Status.FAIL and f.severity is Severity.LOW


def test_invalid_status_rejected():
    with pytest.raises(ValueError):
        make(status="maybe")


def test_missing_id_rejected():
    with pytest.raises(ValueError):
        make(check_id="")


@pytest.mark.parametrize("status", [Status.PASS, Status.INCONCLUSIVE])
def test_non_failures_have_no_risk(status):
    assert make(status=status, severity=Severity.HIGH).severity is Severity.INFO


def test_evidence_is_redacted():
    f = make(evidence="Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc user admin@juice-sh.op")
    assert "eyJ" not in f.evidence
    assert "admin@juice-sh.op" not in f.evidence


# --- de-duplication -----------------------------------------------------

def test_duplicates_dropped():
    fs = FindingSet()
    assert fs.add(make()) is True
    assert fs.add(make()) is False  # same check, url, evidence
    assert len(fs) == 1
    assert fs.summary()["duplicates_dropped"] == 1


def test_different_url_is_not_duplicate():
    fs = FindingSet()
    fs.add(make())
    fs.add(make(url="http://127.0.0.1:3000/api"))
    assert len(fs) == 2


def test_summary_separates_statuses():
    fs = FindingSet()
    fs.extend([
        make(check_id="A", status=Status.PASS),
        make(check_id="B", status=Status.FAIL),
        make(check_id="C", status=Status.INCONCLUSIVE),
        make(check_id="D", status=Status.FAIL),
    ])
    assert fs.summary() == {"pass": 1, "fail": 2, "inconclusive": 1, "not_applicable": 0,
                            "duplicates_dropped": 0}
    assert [f.check_id for f in fs.by_status(Status.FAIL)] == ["B", "D"]
