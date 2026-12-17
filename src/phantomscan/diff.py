# Module: Before/after comparison of two scan reports
# Author: cagri-yalcin
#
# Closes the loop "find -> fix -> verify": scan, apply a fix, scan again, and
# let this module say exactly which findings were fixed, which remain and
# whether anything got worse.
#
# Results are matched on (check_id, path) - NOT on the full URL - so a scan of
# the original app on :3000 can be compared with a scan of the hardened proxy
# on :8080. The comparison only reads two JSON reports; it sends no traffic.

from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import urlsplit

from phantomscan.redact import scrub

# Order in which categories are printed and stored.
CATEGORIES = ("fixed", "still_failing", "new_failure", "resolved", "unchanged", "changed", "new")

LABELS = {
    "fixed": "FIXED",              # fail -> pass
    "still_failing": "STILL FAIL",  # fail -> fail
    "new_failure": "REGRESSION",   # pass / inconclusive / absent -> fail
    "resolved": "GONE",            # fail -> no longer observed (e.g. header removed)
    "unchanged": "SAME",           # pass -> pass, inconclusive -> inconclusive
    "changed": "CHANGED",          # any other status change
    "new": "NEW",                  # not seen before, not a failure
}


def load_report(path: Path) -> dict:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or "results" not in data or "tool" not in data:
        raise ValueError(f"{path}: not a PhantomScan report")
    if data["tool"].get("name") != "phantomscan":
        raise ValueError(f"{path}: report was not produced by PhantomScan")
    return data


def _index(report: dict) -> dict[tuple[str, str], dict]:
    """Map (check_id, path) -> finding dict for all four result states."""
    out: dict[tuple[str, str], dict] = {}
    for status in ("fail", "inconclusive", "pass", "not_applicable"):
        for item in report["results"].get(status, []):
            if "url" not in item:
                continue  # schema 1.0 listed NA as {check_id,title,reason} without a URL
            item = {**item, "status": item.get("status", status)}
            path = urlsplit(item["url"]).path or "/"
            key = (item["check_id"], path)
            # A key can only appear once per status list after de-duplication;
            # if it appears in several lists, the worst status wins.
            out.setdefault(key, item)
    return out


def _category(before: dict | None, after: dict | None) -> str:
    b = before["status"] if before else None
    a = after["status"] if after else None
    if b == "fail" and a == "pass":
        return "fixed"
    if b == "fail" and a == "fail":
        return "still_failing"
    if a == "fail":
        return "new_failure"
    if b == "fail" and a in (None, "not_applicable"):
        return "resolved"
    if b is None:
        return "new"
    if b == a:
        return "unchanged"
    return "changed"


def diff_reports(before: dict, after: dict) -> dict:
    """Compare two PhantomScan reports and return a plain, JSON-serialisable dict."""
    b_idx, a_idx = _index(before), _index(after)
    rows = []
    for key in sorted(set(b_idx) | set(a_idx)):
        b, a = b_idx.get(key), a_idx.get(key)
        ref = a or b
        rows.append({
            "check_id": key[0],
            "path": key[1],
            "title": ref["title"],
            "category": _category(b, a),
            "before": b["status"] if b else None,
            "after": a["status"] if a else None,
            "severity": b["severity"] if (b and b["status"] == "fail") else ref["severity"],
            "evidence_before": b["evidence"] if b else None,
            "evidence_after": a["evidence"] if a else None,
        })
    rows.sort(key=lambda r: (CATEGORIES.index(r["category"]), r["check_id"], r["path"]))
    counts = {c: sum(1 for r in rows if r["category"] == c) for c in CATEGORIES}
    return scrub({
        "tool": {"name": "phantomscan-diff"},
        "before": {"target": before["scan"].get("target"), "started": before["scan"].get("started"),
                   "fail": before["summary"].get("fail")},
        "after": {"target": after["scan"].get("target"), "started": after["scan"].get("started"),
                  "fail": after["summary"].get("fail")},
        "counts": counts,
        "regression": counts["new_failure"] > 0,
        "rows": rows,
    })


def format_diff(result: dict) -> str:
    """Human-readable console output."""
    b, a = result["before"], result["after"]
    lines = [
        f"before: {b['target']}  ({b['fail']} fail)",
        f"after:  {a['target']}  ({a['fail']} fail)",
        "",
    ]
    for r in result["rows"]:
        if r["category"] == "unchanged":
            continue
        arrow = f"{r['before'] or '-'} -> {r['after'] or '-'}"
        lines.append(f"[{LABELS[r['category']]:<10}] {r['check_id']:<12} {r['path']:<38} {arrow}")
    c = result["counts"]
    lines += [
        "",
        f"Fixed {c['fixed'] + c['resolved']}, still failing {c['still_failing']}, "
        f"regressions {c['new_failure']}, unchanged {c['unchanged']}",
    ]
    return "\n".join(lines)


def write_diff_json(result: dict, path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    return path
