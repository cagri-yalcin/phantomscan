# Changelog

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
