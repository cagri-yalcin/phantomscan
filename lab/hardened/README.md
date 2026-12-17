# Hardened lab: fix it and prove it

PhantomScan found configuration issues in OWASP Juice Shop. This folder fixes them **without changing the
application**: the same Juice Shop image runs behind a small [Caddy](https://caddyserver.com) reverse proxy
that adds the missing headers and hides internal error details. Then PhantomScan scans both versions and
`--diff` shows what changed.

| Finding | Fix in [`Caddyfile`](Caddyfile) |
|---|---|
| `PS-HDR-001` No Content-Security-Policy | Enforcing CSP; scripts only from `'self'` and cdnjs, no `'unsafe-inline'` / `'unsafe-eval'` |
| `PS-HDR-005` No Referrer-Policy | `Referrer-Policy: strict-origin-when-cross-origin` |
| `PS-HDR-006` Camera / mic / geolocation unrestricted | `Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(self)` |
| `PS-CORS-001` `Access-Control-Allow-Origin: *` | Header removed (the app is same-origin) |
| `PS-ERR-001` Stack trace in 500 responses | Upstream 5xx replaced by a generic message |
| `PS-INFO-001` (prevent a new finding) | Proxy `Server` header removed |

HSTS stays *inconclusive*: the lab runs on plain HTTP, where HSTS has no effect.

## Run it

Juice Shop must already be running on `127.0.0.1:3000` (see the main README).

```bash
# 1. Start the hardened copy on 127.0.0.1:8080 (wait ~20 s for Juice Shop to boot)
docker compose -f lab/hardened/docker-compose.yml up -d

# 2. Scan before and after
python -m phantomscan --target http://127.0.0.1:3000 --out evidence-remediation/before --sarif
python -m phantomscan --target http://127.0.0.1:8080 --lab --out evidence-remediation/after --sarif

# 3. Compare (reads the two JSON files, sends no traffic)
python -m phantomscan --diff evidence-remediation/before/report.json evidence-remediation/after/report.json --out evidence-remediation

# 4. Seal the evidence, then stop the lab
python -m phantomscan --seal evidence-remediation
docker compose -f lab/hardened/docker-compose.yml down
```

`--diff` exits with code `4` if the "after" scan has a failure the "before" scan did not, so the same command
can guard a CI pipeline against regressions.

## Limits

- A proxy is a mitigation, not a code fix. The stack trace is still produced inside the app and should be
  disabled there (`NODE_ENV=production`, a custom Express error handler).
- The CSP is tuned so the scan passes and the page still loads its own scripts. A production CSP should be
  tested against every page of the real application.
- Only reachable on `127.0.0.1`; the Juice Shop container behind the proxy publishes no port at all.
