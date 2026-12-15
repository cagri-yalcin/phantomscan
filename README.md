# PhantomScan

Scope-locked HTTP security configuration assessor built for **Operation Phantom – Challenge 001**.
It analyses HTTP responses and security headers of a **local** OWASP Juice Shop instance and
produces evidence-backed findings in JSON and HTML.

> Educational lab tool. It only accepts `127.0.0.1` / `localhost` targets and must never be
> pointed at real websites, other participants' machines or the public Juice Shop demo.

## Status

Work in progress – project skeleton only.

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

TBD.
