# PhantomScan

Scope-locked HTTP security configuration assessor built for **Operation Phantom – Challenge 001**.
It analyses HTTP responses and security headers of a **local** OWASP Juice Shop instance and
produces evidence-backed findings in JSON and HTML.

> Educational lab tool. It only accepts `127.0.0.1` / `localhost` targets and must never be
> pointed at real websites, other participants' machines or the public Juice Shop demo.

## Status

R1 (scope control), R2 (analysis), R3 (finding model), R4 (tests) and R5 (JSON + HTML report) implemented.

## Checks

| ID | Check | Type |
|---|---|---|
| PS-HDR-001 | Content-Security-Policy present and not weakened | passive, HTML only |
| PS-HDR-002 | Clickjacking protection (X-Frame-Options / frame-ancestors) | passive, HTML only |
| PS-HDR-003 | X-Content-Type-Options: nosniff | passive |
| PS-HDR-004 | Strict-Transport-Security (inconclusive on plain HTTP) | passive |
| PS-HDR-005 | Referrer-Policy | passive, HTML only |
| PS-HDR-006 | Permissions-Policy restricts camera / microphone / geolocation | passive, HTML only |
| PS-CORS-001 | Wildcard `Access-Control-Allow-Origin` | passive |
| PS-CORS-002 | Arbitrary Origin reflected (one GET with a `.invalid` Origin) | active, read-only |
| PS-INFO-001 | Server / X-Powered-By technology and version disclosure | passive |
| PS-CKE-001 | Cookie HttpOnly / SameSite / Secure (Secure only on HTTPS) | passive |
| PS-ERR-001 | Stack trace in error response (one GET to a non-existent path) | active, read-only |
| PS-SCOPE-001 | Redirect leaving the lab scope (recorded, never followed) | passive |

Each result is **fail**, **pass**, **inconclusive** (could not be evaluated) or **not applicable**
(no suitable response observed). A missing header is reported as a hardening gap, not as an
exploitable vulnerability.

## Safety defaults

- Only `127.0.0.1` / `localhost` on the target port; every redirect hop is re-checked.
- GET/HEAD only, 50-request budget, 5 s timeout, 100 ms delay between requests.
- Evidence is redacted (JWTs, e-mails, cookie values, credentials) before it is stored.

## Test environment

| Item | Value |
|---|---|
| Target | OWASP Juice Shop `20.5.0` |
| Image | `bkimminich/juice-shop:latest` |
| Image ID | `sha256:4ad6595d7d2163136f8e54aaf6a38dea37aa1d470f46cd4da1160e659f6ccccd` |
| Bind address | `127.0.0.1:3000` (loopback only) |
| Host OS | Windows, Docker Desktop (WSL 2) |
| Python | 3.13 (venv) |

Run command:

```
docker run -d --name juiceshop -p 127.0.0.1:3000:3000 bkimminich/juice-shop
```

Isolation evidence is stored in `evidence/` (loopback-only listener, LAN access timeout).

## Installation

```
python -m venv .venv
.venv\Scripts\activate
pip install -e .[dev]
```

## Usage

```
python -m phantomscan --target http://127.0.0.1:3000
```

Options: `--budget N`, `--timeout S`, `--out DIR` (default `out/`), `--no-report`.
Reports are written to `out/report.json` and `out/report.html`.

Exit codes: `0` scan completed, `1` integrity check failed, `2` target refused by scope control, `3` target unreachable.

### Evidence integrity

Every scan writes `out/SHA256SUMS` next to the reports. The `evidence/` folder is sealed the same way:

```
python -m phantomscan --seal evidence      # create evidence/SHA256SUMS
python -m phantomscan --verify evidence    # detect modified, missing or added files
```

The manifest uses the standard `sha256sum` format, so reviewers can verify it without trusting this tool
(`sha256sum -c SHA256SUMS` on Linux/macOS, `certutil -hashfile <file> SHA256` on Windows).

## Tests

```
pytest
```

## Project structure

```
src/phantomscan/   source code
tests/             unit tests (synthetic HTTP responses)
docs/              technical report
evidence/          anonymised evidence
```

## AI and third-party usage

Code and documentation were developed with assistance from Claude (Anthropic).
Third-party libraries: `requests`, `jinja2`, `pytest`. Full list in `pyproject.toml`.

## License

MIT – see `LICENSE`. Intended for use against your own local lab only.
