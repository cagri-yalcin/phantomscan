# Module: JSON and HTML report writers (R5)
# Author: cagri-yalcin
#
# HTML uses Jinja2 with autoescape ON: header values come from the target
# server, so a malicious response could otherwise inject script into our own
# report (stored XSS in the security tool itself).

from __future__ import annotations

import json
from pathlib import Path

from jinja2 import Environment

from phantomscan.report.builder import group_by_check

_env = Environment(autoescape=True, trim_blocks=True, lstrip_blocks=True)

HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>PhantomScan report - {{ r.scan.target }}</title>
<style>
  :root { --fail:#c0392b; --pass:#1e8449; --inc:#b9770e; --na:#7f8c8d; --ink:#1c1f23; --mute:#5d6670; --line:#e3e6ea; }
  * { box-sizing: border-box; }
  body { font: 15px/1.5 system-ui, -apple-system, "Segoe UI", sans-serif; color: var(--ink); max-width: 1000px; margin: 0 auto; padding: 32px 20px; }
  h1 { font-size: 26px; margin: 0 0 4px; } h2 { font-size: 19px; margin: 36px 0 12px; border-bottom: 2px solid var(--line); padding-bottom: 6px; }
  .meta { color: var(--mute); font-size: 13px; }
  .cards { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin: 24px 0; }
  .card { border: 1px solid var(--line); border-radius: 8px; padding: 14px; }
  .card b { display: block; font-size: 28px; }
  .card.fail b { color: var(--fail); } .card.pass b { color: var(--pass); } .card.inc b { color: var(--inc); } .card.na b { color: var(--na); }
  .f { border: 1px solid var(--line); border-left: 4px solid var(--c); border-radius: 6px; padding: 12px 14px; margin: 10px 0; }
  .f.fail { --c: var(--fail); } .f.pass { --c: var(--pass); } .f.inconclusive { --c: var(--inc); }
  .f h3 { font-size: 15px; margin: 0 0 6px; }
  .tag { display: inline-block; font-size: 11px; font-weight: 600; text-transform: uppercase; padding: 1px 7px; border-radius: 10px; background: #eef0f2; margin-right: 4px; }
  .sev-high { background: #f5b7b1; } .sev-medium { background: #fad7a0; } .sev-low { background: #d6eaf8; }
  code, .ev { font: 13px/1.4 ui-monospace, Consolas, monospace; }
  .ev { background: #f6f7f8; padding: 6px 8px; border-radius: 4px; word-break: break-all; margin: 6px 0; }
  .lbl { color: var(--mute); font-size: 12px; font-weight: 600; text-transform: uppercase; }
  ul.urls { margin: 4px 0; padding-left: 18px; font-size: 13px; }
  table { border-collapse: collapse; width: 100%; font-size: 14px; } td, th { text-align: left; padding: 6px 8px; border-bottom: 1px solid var(--line); }
  footer { margin-top: 40px; color: var(--mute); font-size: 12px; }
  @media (max-width: 640px) { .cards { grid-template-columns: repeat(2, 1fr); } }
</style>
</head>
<body>
<h1>PhantomScan report</h1>
<div class="meta">
  Target <code>{{ r.scan.target }}</code> &middot; {{ r.scan.started }} &rarr; {{ r.scan.finished }} &middot;
  {{ r.scan.requests_used }}/{{ r.scan.budget }} requests &middot; {{ r.tool.name }} {{ r.tool.version }}
</div>

<div class="cards">
  <div class="card fail"><b>{{ r.summary.fail }}</b>Fail</div>
  <div class="card inc"><b>{{ r.summary.inconclusive }}</b>Inconclusive</div>
  <div class="card pass"><b>{{ r.summary.pass }}</b>Pass</div>
  <div class="card na"><b>{{ r.summary.not_applicable }}</b>Not applicable</div>
</div>

{% macro finding(f) %}
<div class="f {{ f.status }}">
  <h3>
    {% if f.status == "fail" %}<span class="tag sev-{{ f.severity }}">{{ f.severity }}</span>{% endif %}
    <span class="tag">conf: {{ f.confidence }}</span>
    <code>{{ f.check_id }}</code> {{ f.title }}
  </h3>
  <div class="lbl">Evidence</div><div class="ev">{{ f.evidence }}</div>
  <div class="lbl">Affected URL{{ "s" if f.urls|length > 1 }}</div>
  <ul class="urls">{% for u in f.urls %}<li><code>{{ u }}</code></li>{% endfor %}</ul>
  <div class="lbl">Rationale</div><div>{{ f.rationale }}</div>
  {% if f.remediation %}<div class="lbl" style="margin-top:6px">Remediation</div><div>{{ f.remediation }}</div>{% endif %}
  {% if f.references %}<div class="meta">{% for ref in f.references %}<a href="{{ ref }}" rel="noopener noreferrer">{{ ref }}</a>{{ " &middot; "|safe if not loop.last }}{% endfor %}</div>{% endif %}
  <div class="meta">{{ f.timestamp }} &middot; id {{ f.fingerprint }}</div>
</div>
{% endmacro %}

<h2>Failed checks ({{ fail|length }} groups)</h2>
{% for f in fail %}{{ finding(f) }}{% else %}<p>None.</p>{% endfor %}

<h2>Inconclusive checks</h2>
{% for f in inconclusive %}{{ finding(f) }}{% else %}<p>None.</p>{% endfor %}

<h2>Passed checks</h2>
{% for f in passed %}{{ finding(f) }}{% else %}<p>None.</p>{% endfor %}

<h2>Not applicable</h2>
{% if r.results.not_applicable %}
<table><tr><th>Check</th><th>Title</th><th>Reason</th></tr>
{% for n in r.results.not_applicable %}<tr><td><code>{{ n.check_id }}</code></td><td>{{ n.title }}</td><td>{{ n.reason }}</td></tr>{% endfor %}
</table>
{% else %}<p>Every check produced a result.</p>{% endif %}

<footer>{{ r.disclaimer }}</footer>
</body>
</html>
"""


def write_json(report: dict, path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    return path


def render_html(report: dict) -> str:
    template = _env.from_string(HTML_TEMPLATE)
    return template.render(
        r=report,
        fail=group_by_check(report["results"]["fail"]),
        inconclusive=group_by_check(report["results"]["inconclusive"]),
        passed=group_by_check(report["results"]["pass"]),
    )


def write_html(report: dict, path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_html(report), encoding="utf-8")
    return path
