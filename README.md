<p align="center">
  <img src="docs/assets/banner.svg" alt="PhantomScan – scope-locked HTTP security configuration assessor" width="100%">
</p>

<p align="center">
  <img alt="Python" src="https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white">
  <a href="https://github.com/cagri-yalcin/phantomscan/actions/workflows/tests.yml"><img alt="Tests" src="https://img.shields.io/github/actions/workflow/status/cagri-yalcin/phantomscan/tests.yml?branch=main&label=tests&logo=github"></a>
  <img alt="Target" src="https://img.shields.io/badge/target-OWASP%20Juice%20Shop%2020.5.0-f59e0b">
  <img alt="Scope" src="https://img.shields.io/badge/scope-127.0.0.1%20only-7c3aed">
  <img alt="License" src="https://img.shields.io/badge/license-MIT-blue">
  <a href="https://github.com/cagri-yalcin/phantomscan/actions/workflows/lab.yml"><img alt="Before/after lab" src="https://img.shields.io/github/actions/workflow/status/cagri-yalcin/phantomscan/lab.yml?branch=main&label=before%2Fafter%20lab&logo=docker"></a>
  <a href="https://github.com/cagri-yalcin/phantomscan/releases"><img alt="Release" src="https://img.shields.io/github/v/release/cagri-yalcin/phantomscan?label=release"></a>
</p>

<p align="center">
  <b>Operation Phantom · Season 01 · Challenge 001</b><br>
  A Python tool that inspects the HTTP responses of a <b>local</b> OWASP Juice Shop, reports security
  configuration findings <b>with evidence</b>, and refuses to touch anything outside the lab.
</p>

---

> **Educational lab tool.** It only accepts `127.0.0.1` / `localhost` targets and must never be pointed at
> real websites, other participants' machines or the public Juice Shop demo.

## Highlights

| | |
|---|---|
| 🔒 **Scope-locked by design** | Exact allow-list (`127.0.0.1`, `localhost`, same port). Tricks like `127.1`, `0x7f.0.0.1`, `127.0.0.1@evil.example` and backslash confusion are refused. Every redirect hop is re-checked and never followed out of scope. |
| 🧾 **Evidence, not opinions** | Every finding carries a check ID, UTC timestamp, redacted evidence, confidence level, risk rationale and a fix. |
| 🎯 **False-positive aware** | Four explicit states: pass / fail / inconclusive / not applicable. A check only reports *not applicable* when it decided so itself; a check that produced nothing is *inconclusive*. HSTS is not judged on plain HTTP; page-only headers are not demanded from JSON APIs. |
| 🕵️ **Secrets never stored** | JWTs, e-mails, credentials, cookie values, URL user-info and secret query parameters are masked in evidence, URLs, errors, console, JSON, HTML and SARIF – proven by a synthetic-secret regression test. |
| 🔏 **Sealed evidence** | `SHA256SUMS` manifest in standard `sha256sum` format – reviewers can verify without trusting this tool. |
| 🖥️ **Small control panel** | `--dashboard` opens a local, token-protected panel: scan, verify, diff and browse reports with fixed, scope-locked actions. |
| 🧪 **233 offline tests · 95% coverage** | Synthetic HTTP layer plus real loopback sockets; no traffic leaves the machine during testing. |
| 🔁 **Find → fix → verify** | `--diff` compares two scans (fixed / still failing / regression); [`lab/hardened`](lab/hardened) fixes every finding at the edge and proves it. |
| 📤 **SARIF export** | `--sarif` writes SARIF 2.1.0 for GitHub code scanning and other security tools. |
| 🐢 **Gentle by default** | GET/HEAD only, 50-request budget, 5 s timeout, 100 ms delay. A full scan uses **5 requests**. |

## See it in action

<p align="center">
  <img src="docs/assets/demo.gif" alt="PhantomScan refusing out-of-scope targets, detecting tampered evidence and running its tests" width="85%">
</p>

Real output, recorded from the released code: out-of-scope targets are refused, a tampered evidence file is
detected, and the offline test suite passes.

## Verify it yourself in 60 seconds (no Docker needed)

These steps only need Python 3.11+. They send **no** traffic to any target.

```bash
git clone https://github.com/cagri-yalcin/phantomscan
cd phantomscan
pip install -e .[dev]

pytest -q                                                  # 233 passed
python -m phantomscan --verify evidence                    # INTACT: 10 file(s) verified
python -m phantomscan --target https://demo.owasp-juice.shop   # REFUSED, exit code 2
python -m phantomscan --target http://127.0.0.1@evil.example   # REFUSED, exit code 2
```

The same tests also run automatically on Python 3.11, 3.12 and 3.13 on every push
([GitHub Actions](https://github.com/cagri-yalcin/phantomscan/actions/workflows/tests.yml)).

## Results against Juice Shop 20.5.0

<p align="center">
  <img src="docs/assets/report.png" alt="PhantomScan HTML report" width="85%">
</p>

| ID | Finding | Severity | Status |
|---|---|:---:|:---:|
| `PS-ERR-001` | Stack trace with internal paths in error responses | 🟠 Medium | ❌ Fail |
| `PS-HDR-001` | No Content-Security-Policy | 🟠 Medium | ❌ Fail |
| `PS-CORS-001` | `Access-Control-Allow-Origin: *` on page and REST API | 🔵 Low | ❌ Fail |
| `PS-HDR-006` | Permissions-Policy present but camera/mic/geolocation unrestricted | 🔵 Low | ❌ Fail |
| `PS-HDR-005` | No Referrer-Policy (browser default mitigates) | 🔵 Low | ❌ Fail |
| `PS-HDR-004` | HSTS – not meaningful on plain HTTP | – | ⚠️ Inconclusive |
| `PS-HDR-002` | Clickjacking protection (`X-Frame-Options: SAMEORIGIN`) | – | ✅ Pass |
| `PS-HDR-003` | `X-Content-Type-Options: nosniff` | – | ✅ Pass |
| `PS-INFO-001` | No version-disclosing headers | – | ✅ Pass |
| `PS-CORS-002` | Arbitrary Origin not reflected | – | ✅ Pass |

Every result above was **independently cross-checked with `curl`**
([`evidence/manual_headers_root.txt`](evidence/manual_headers_root.txt),
[`evidence/manual_error_page.html`](evidence/manual_error_page.html)). No false positives were found.

## Fix it and prove it (v0.2.0)

Finding problems is half the job. [`lab/hardened/`](lab/hardened) runs the **same Juice Shop image** behind a
small Caddy reverse proxy that fixes every finding without touching the application, and `--diff` proves it:

| Finding | Fix at the edge |
|---|---|
| `PS-HDR-001` No CSP | Enforcing CSP, no `'unsafe-inline'` / `'unsafe-eval'` for scripts |
| `PS-HDR-005` No Referrer-Policy | `strict-origin-when-cross-origin` |
| `PS-HDR-006` Sensitive features open | `camera=(), microphone=(), geolocation=()` |
| `PS-CORS-001` Wildcard CORS | `Access-Control-Allow-Origin` removed |
| `PS-ERR-001` Stack trace | Upstream 5xx replaced by a generic message |

Real result from the [first CI lab run](https://github.com/cagri-yalcin/phantomscan/actions/runs/49908416682)
(fresh GitHub runner, Juice Shop 20.5.0, commit `5e4293e`):

```text
$ python -m phantomscan --diff before/report.json after/report.json
before: http://127.0.0.1:3000  (6 fail)
after:  http://127.0.0.1:8080  (0 fail)

[FIXED     ] PS-ERR-001   /rest/phantomscan-nonexistent-probe    fail -> pass
[FIXED     ] PS-HDR-001   /                                      fail -> pass
[FIXED     ] PS-HDR-005   /                                      fail -> pass
[FIXED     ] PS-HDR-006   /                                      fail -> pass
[GONE      ] PS-CORS-001  /                                      fail -> -
[GONE      ] PS-CORS-001  /rest/admin/application-version        fail -> -

Fixed 6, still failing 0, regressions 0, unchanged 8
```

The "before" scan on the runner reproduces the original lab result exactly (6 fail), and the hardened copy has
**no failures and no regressions**. HSTS stays inconclusive on both, as expected on plain HTTP.

This runs automatically on every push in the [**lab** workflow](https://github.com/cagri-yalcin/phantomscan/actions/workflows/lab.yml):
a fresh GitHub runner starts both apps on its loopback interface, scans them, runs `--diff` and publishes the
sealed reports as a downloadable artifact.

Results are matched on check ID and path, so the original app on `:3000` and the hardened one on `:8080` can be
compared directly. The comparison only reads the two JSON files and sends no traffic. (Since v0.3.0 the
CORS rows read `fail -> not_applicable`, because the check now states explicitly that no CORS header was sent.) Step-by-step instructions:
[`lab/hardened/README.md`](lab/hardened/README.md).

## Review hardening (v0.3.0)

After the first submission a mentor reviewed the code and proposed six improvements (priority: 1-3) plus a
small control panel. All of them are implemented and covered by tests:

| # | Feedback | What changed | Proven by |
|---|---|---|---|
| 01 | Scope hardening | Challenge mode accepts **only** `http://127.0.0.1:3000` / `localhost:3000`; other loopback ports need an explicit `--lab`. System proxy variables (`HTTP_PROXY`…) are ignored, `localhost` must resolve to loopback only, and every response is checked **at socket level**: if the TCP peer is not a loopback address the result is discarded and the scan stops (fail-closed). | `tests/test_scope_hardening.py` – real `ThreadingHTTPServer`, proxy env set to a trap, non-loopback peer simulated |
| 02 | Manifest security | `SHA256SUMS` stays in standard `sha256sum` format, but absolute paths, `..`, backslashes, control characters, symlinks (in the folder or as the manifest), malformed and duplicate lines are rejected and reported separately (`MALFORMED` / `REJECTED` / `DUPLICATE`). | `tests/test_integrity.py` |
| 03 | Four-state results | `NOT_APPLICABLE` is a real status that a check emits itself, with a reason. A check that produced no result is now **inconclusive – "did not run or produced no result"**, never silently N/A. | `tests/test_report.py`, `tests/test_reporting_v03.py` |
| 04 | Memory & request limits | Bodies are streamed and cut at 64 KB **while downloading**; `--budget` (1-200) and `--timeout` (0.5-30 s) are validated; timeouts, refused peers, truncated bodies and budget stops are listed in `scan.interruptions` and on the console. | `tests/test_scope_hardening.py`, `tests/test_reporting_v03.py` |
| 05 | Sensitive data | URL user-info and secret query values are masked in finding URLs, errors, interruptions and console output, and the whole report is scrubbed again before JSON/HTML/SARIF/diff are written. | synthetic-secret regression test across console, JSON, HTML and SARIF |
| 06 | Consistent reporting | `schema_version` (1.1), the full `check_set`, `scan.target_version` (read from the app) and `fail_records` vs `fail_issues` – Juice Shop 20.5.0 gives **6 failed records = 5 distinct issues** (CORS wildcard is seen on two URLs). CI runs the tests with coverage (95%). | `tests/test_report.py`, CI log |

## Control panel

```bash
python -m phantomscan --dashboard          # prints http://127.0.0.1:8765/?t=<one-time token>
```

<p align="center">
  <img src="docs/assets/dashboard.png" alt="PhantomScan local control panel: latest run, actions, diff output and run history" width="85%">
</p>

A deliberately small UI on top of the CLI – it adds no new capability. The buttons call the same CLI with
**fixed** arguments (`:3000`, or `:8080 --lab`); no target, path or flag can be typed in. Because the panel is a
web app itself, it gets the same care: it listens on `127.0.0.1` only, needs the random token printed in the
terminal (exchanged for an `HttpOnly; SameSite=Strict` cookie), checks the `Host` header (DNS rebinding) and the
`Origin` of every POST (CSRF), refuses path traversal in run names, escapes all output and sends a strict CSP with
no JavaScript at all. It passes PhantomScan's own header checks (`tests/test_dashboard.py`).

## How it works

```mermaid
flowchart LR
    A[CLI] --> B[Scope<br/>allow-list]
    B --> C[SafeClient<br/>budget · timeout · manual redirects]
    C --> D[Passive checks<br/>9 header checks]
    C --> E[Read-only probes<br/>CORS · error page]
    D --> F[FindingSet<br/>redact · dedupe · 4 states]
    E --> F
    F --> G[JSON report]
    F --> H[HTML report]
    F --> I[SHA256SUMS seal]
```

## Quick start

```bash
# 1. Start Juice Shop on loopback only
docker run -d --name juiceshop -p 127.0.0.1:3000:3000 bkimminich/juice-shop

# 2. Install
python -m venv .venv
.venv\Scripts\activate          # Linux/macOS: source .venv/bin/activate
pip install -e .[dev]

# 3. Scan
python -m phantomscan --target http://127.0.0.1:3000

# 4. Test
pytest
```

Reports are written to `out/report.json` and `out/report.html`.

```text
phantomscan 0.3.0 - scope: http://127.0.0.1:3000 - budget: 50

[FAIL] medium PS-HDR-001   Content-Security-Policy  <http://127.0.0.1:3000/>
                Content-Security-Policy: (absent)
[FAIL] medium PS-ERR-001   Verbose error / stack trace disclosure  <.../rest/phantomscan-nonexistent-probe>
                HTTP 500; stack trace fragment: at Layer.handle [as handle_request] (/juice-shop/node_modules/...)
[ ?? ]        PS-HDR-004   Strict-Transport-Security  <http://127.0.0.1:3000/>
                Target served over plain HTTP; HSTS is only honoured over HTTPS.
[PASS]        PS-HDR-002   Clickjacking protection  <http://127.0.0.1:3000/>
                X-Frame-Options: SAMEORIGIN
...
Summary: 6 fail records (5 distinct issues), 6 pass, 2 inconclusive, 7 not applicable, 0 not run, 0 duplicates dropped
[budget] 5/50 requests used
[target] version: 20.5.0
```

```text
$ python -m phantomscan --target https://demo.owasp-juice.shop
[scope] REFUSED: 'https://demo.owasp-juice.shop': host 'demo.owasp-juice.shop' not in allow-list
```

**Options:** `--lab` (allow another loopback port, e.g. `:8080`), `--budget N` (1-200), `--timeout S` (0.5-30), `--out DIR`, `--no-report`, `--sarif`, `--diff BEFORE AFTER`, `--seal DIR`, `--verify DIR`, `--dashboard [--port P] [--runs DIR]`
**Exit codes:** `0` done · `1` integrity check failed / unreadable report · `2` refused by scope control · `3` target unreachable · `4` `--diff` found a regression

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

A missing header is reported as a **hardening gap**, not as an exploitable vulnerability.

## Evidence & integrity

| File | What it proves |
|---|---|
| `evidence/netstat_isolation.txt` | Juice Shop listens on `127.0.0.1:3000` only |
| `evidence/phone_access_timeout.png` | A phone on the same LAN cannot reach the target |
| `evidence/phone_router_reachable.png` | …while the same phone *can* reach the router (same network) |
| `evidence/environment.txt` | Image ID and Juice Shop version, taken from the system |
| `evidence/scope_refusal.txt` | External target refused |
| `evidence/scan_report.json` / `.html` | Full scan output |
| `evidence/SHA256SUMS` | Integrity seal for all of the above |

```bash
python -m phantomscan --verify evidence    # INTACT: 10 file(s) verified
```

`.gitattributes` stores `evidence/` byte-exact, so the hashes verify on Windows, Linux and macOS alike.

## Test environment

| Item | Value |
|---|---|
| Target | OWASP Juice Shop `20.5.0` |
| Image | `bkimminich/juice-shop:latest` |
| Image ID | `sha256:4ad6595d7d2163136f8e54aaf6a38dea37aa1d470f46cd4da1160e659f6ccccd` |
| Bind address | `127.0.0.1:3000` (loopback only) |
| Host | Windows, Docker Desktop (WSL 2), Python 3.13 venv |

## Project structure

```
src/phantomscan/   source code (scope, client, checks, findings, report, integrity)
tests/             233 tests (synthetic HTTP + real loopback sockets), 95% coverage
lab/hardened/      Caddy proxy that fixes the findings (before/after demo)
docs/              technical report (PDF)
evidence/          sealed, anonymised evidence
```

📄 **Technical report:** [`docs/technical_report.pdf`](docs/technical_report.pdf)

## AI and third-party usage

Code and documentation were developed with assistance from Claude (Anthropic); every result was run and verified
in the local lab. Third-party libraries: `requests`, `jinja2`, `pytest` (see `pyproject.toml`). No existing scanner
code was reused.

## Türkçe özet

**PhantomScan**, yerel OWASP Juice Shop lab ortamının HTTP yanıtlarını inceleyip güvenlik yapılandırma
bulgularını **kanıtıyla** raporlayan bir Python aracıdır.

- **Kapsam kilidi:** Yalnızca `127.0.0.1` / `localhost` kabul edilir. `127.1`, `0x7f.0.0.1`,
  `127.0.0.1@evil.example` gibi hileler reddedilir; her yönlendirme yeniden kontrol edilir, kapsam dışına asla gidilmez.
- **Kanıtlı bulgular:** Her bulguda kontrol kimliği, zaman damgası, maskelenmiş kanıt, güven düzeyi, risk gerekçesi ve çözüm önerisi var.
- **Yanlış pozitif kontrolü:** Geçti / kaldı / değerlendirilemedi / uygulanamaz ayrımı; düz HTTP'de HSTS yargılanmaz.
- **Mühürlü kanıt:** `evidence/` klasörü SHA-256 ile mühürlüdür; tek bir değişiklik bile `--verify` ile yakalanır.
- **Sonuç (Juice Shop 20.5.0):** 5 istekte 5 farklı sorun (6 kayıt): stack trace sızıntısı, eksik CSP, CORS wildcard, kısıtlanmamış Permissions-Policy, eksik Referrer-Policy. Tümü `curl` ile bağımsız olarak doğrulandı.
- **Bul → düzelt → doğrula (v0.2.0):** `lab/hardened/` aynı Juice Shop'u bulguları düzelten bir Caddy proxy'nin arkasında çalıştırır; `--diff` iki taramayı karşılaştırıp neyin düzeldiğini gösterir. GitHub'daki otomatik lab çalışmasında gerçek sonuç: **6 bulgu → 0 bulgu, 0 regresyon**. Bulgular `--sarif` ile GitHub güvenlik sekmesine aktarılabilir.
- **Mentor geri bildirimi (v0.3.0):** 6 önerinin hepsi uygulandı – sıkılaştırılmış kapsam (challenge modu yalnızca `:3000`, sistem proxy'si yok sayılır, bağlantının gerçekten loopback'ten cevaplandığı soket düzeyinde doğrulanır), güvenli manifest (yol/symlink/bozuk/tekrarlı satır reddi), açık 4 durumlu sonuç modeli, indirme sırasında boyut sınırı ve kesintilerin raporlanması, URL/hata/konsol dahil her çıktıda maskeleme, şema sürümü + kontrol seti + hedef sürüm + "6 kayıt / 5 farklı sorun" ayrımı.
- **Kontrol paneli:** `python -m phantomscan --dashboard` – yalnızca 127.0.0.1'de çalışan, token korumalı küçük bir arayüz; tara, doğrula, karşılaştır, raporları aç.
- **Test:** 233 çevrimdışı test, %95 kod kapsamı; her push'ta GitHub Actions'ta çalışır.

📄 Ayrıntılar: [`docs/technical_report.pdf`](docs/technical_report.pdf)

## Author

**Çağrı Yalçın** — cybersecurity (purple team) · web application security · Python & C#

[![LinkedIn](https://img.shields.io/badge/LinkedIn-%C3%87a%C4%9Fr%C4%B1%20Yal%C3%A7%C4%B1n-0A66C2?logo=linkedin&logoColor=white)](https://www.linkedin.com/in/ibrahim-%C3%A7a%C4%9Fr%C4%B1-yal%C3%A7%C4%B1n-5571b5420/)
[![Freelancer](https://img.shields.io/badge/Freelancer-cagriyalcin05-29B2FE?logo=freelancer&logoColor=white)](https://www.freelancer.com/u/cagriyalcin05)
[![GitHub](https://img.shields.io/badge/GitHub-cagri--yalcin-181717?logo=github&logoColor=white)](https://github.com/cagri-yalcin)

## License

MIT – see [`LICENSE`](LICENSE). Intended for use against your own local lab only.
