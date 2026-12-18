# Changelog

## 0.3.0 – review hardening + control panel

Implements the six suggestions from the mentor review (priority 1-3 first) and adds a small local UI.

- **Scope (01):** challenge mode only accepts `http://127.0.0.1:3000` / `localhost:3000`; other loopback ports
  require `--lab`. Proxy environment variables are ignored (`trust_env=False`), `localhost` must resolve to
  loopback only, and the TCP peer of every response is checked – non-loopback peers fail closed (exit code 2).
- **Manifest (02):** unsafe paths, symlinks, malformed and duplicate lines are rejected and reported
  (`MALFORMED` / `REJECTED` / `DUPLICATE`); the standard `sha256sum` format is kept.
- **Four states (03):** explicit `not_applicable` findings with a reason; a check with no result is
  `inconclusive` ("did not run or produced no result").
- **Limits (04):** streamed download with the 64 KB cap enforced while reading; `--budget` 1-200 and
  `--timeout` 0.5-30 validated; interruptions (timeout, refused peer, truncated body, budget stop) are reported
  in `scan.interruptions` and on the console.
- **Redaction (05):** URL user-info and secret query values masked everywhere; reports and diffs are scrubbed
  before writing; synthetic-secret regression test over console, JSON, HTML and SARIF.
- **Reporting (06):** `schema_version` 1.1, `check_set`, `scan.target_version`, `fail_records` / `fail_issues`
  ("6 fail records (5 distinct issues)"); CI runs with coverage (95%).
- **Control panel:** `--dashboard` – loopback-only, token + SameSite cookie, Host/Origin checks, fixed actions,
  no JavaScript, strict CSP.
- `--diff` reads both 1.0 and 1.1 reports; `fail -> not_applicable` counts as resolved.
- 233 tests (was 149). Refused panel POSTs drain their body first (fixes WinError 10053 on Windows).

## 0.2.0 – find → fix → verify

- `--diff BEFORE AFTER`: compares two reports by check ID and path; reports fixed, still failing, gone and
  regressed results; exit code `4` on regression. Reads files only, sends no traffic.
- `--sarif`: SARIF 2.1.0 export (failures only) for GitHub code scanning and other security tools; the file is
  included in the scan's `SHA256SUMS`.
- `lab/hardened/`: Docker Compose lab with a Caddy reverse proxy that fixes every finding of the 0.1.0 scan at
  the edge, published on `127.0.0.1:8080` only.
- 15 new tests (149 in total), including an end-to-end before/after scan on synthetic traffic.
- No change to scope control, checks or report format: 0.1.0 results are reproduced exactly.

## 0.1.0 – Operation Phantom Challenge 001 submission

- Scope-locked HTTP security configuration assessor for a local OWASP Juice Shop.
- 9 passive checks, 2 read-only probes, JSON/HTML reports, SHA-256 evidence sealing, 134 tests.
- Technical report: `docs/technical_report.pdf`.
