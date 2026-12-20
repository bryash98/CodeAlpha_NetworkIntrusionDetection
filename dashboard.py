#!/usr/bin/env python3
"""
Build a self-contained HTML dashboard from Suricata EVE alerts.

    python3 dashboard.py --eve /var/log/suricata/eve.json -o dashboard.html
    python3 dashboard.py --eve sample/eve_sample.json -o dashboard.html

Open dashboard.html in a browser. The page has no external dependencies.
Alert fields can be attacker-controlled, so data is embedded as escaped JSON and
rendered with textContent (never innerHTML) to prevent script injection.
"""

import argparse
import json
import sys
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import List

from nids.parser import Alert, read_alerts


def build_summary(alerts: List[Alert], top: int = 8, recent: int = 25) -> dict:
    alerts = sorted(alerts, key=lambda a: a.time)
    summary = {
        "generated": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "total": len(alerts),
        "severity": {"high": 0, "medium": 0, "low": 0},
        "signatures": [],
        "sources": [],
        "timeline": [],
        "bucket_minutes": 1,
        "recent": [],
    }
    if not alerts:
        return summary

    for alert in alerts:
        summary["severity"][alert.severity_name] += 1
    summary["signatures"] = [{"name": n, "count": c} for n, c in Counter(a.signature for a in alerts).most_common(top)]
    summary["sources"] = [{"name": n, "count": c} for n, c in Counter(a.src_ip for a in alerts).most_common(top)]

    # Timeline: about 48 bars, bucket size rounded up to whole minutes.
    first, last = alerts[0].time, alerts[-1].time
    span_minutes = max(1.0, (last - first).total_seconds() / 60)
    bucket = max(1, int(-(-span_minutes // 48)))
    summary["bucket_minutes"] = bucket
    start = first.astimezone(timezone.utc).replace(second=0, microsecond=0)
    n_buckets = int((last - start).total_seconds() // (bucket * 60)) + 1
    counts = [0] * n_buckets
    for alert in alerts:
        counts[int((alert.time - start).total_seconds() // (bucket * 60))] += 1
    summary["timeline"] = [
        {"label": (start + timedelta(minutes=i * bucket)).strftime("%H:%M"), "count": c}
        for i, c in enumerate(counts)
    ]

    summary["recent"] = [
        {
            "time": a.time.astimezone(timezone.utc).strftime("%H:%M:%S"),
            "severity": a.severity_name,
            "signature": a.signature,
            "src": a.src_ip,
            "dst": f"{a.dest_ip}:{a.dest_port}" if a.dest_port is not None else a.dest_ip,
            "proto": a.proto,
        }
        for a in reversed(alerts[-recent:])
    ]
    return summary


def safe_json(data: dict) -> str:
    """JSON that is safe to place inside a <script> tag."""
    return (json.dumps(data)
            .replace("<", "\\u003c").replace(">", "\\u003e")
            .replace("&", "\\u0026").replace("\u2028", "\\u2028").replace("\u2029", "\\u2029"))


TEMPLATE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>NIDS Dashboard</title>
<style>
:root{--bg:#f4f6fb;--card:#fff;--text:#1b2130;--muted:#5d667a;--border:#dde2ee;--high:#d93025;--medium:#e8a200;--low:#1a8fbf;--bar:#3f63e6}
@media (prefers-color-scheme:dark){:root{--bg:#10131a;--card:#1a1f2b;--text:#e8ebf4;--muted:#98a2b8;--border:#2a3142;--high:#ff7266;--medium:#f2bd3d;--low:#5bc0eb;--bar:#7d9bff}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}
header{padding:24px 20px 4px;max-width:1100px;margin:0 auto}h1{margin:0;font-size:26px}.sub{color:var(--muted);margin:2px 0 0}
main{max-width:1100px;margin:0 auto;padding:12px 16px 48px;display:grid;gap:14px;grid-template-columns:repeat(12,1fr)}
.card{background:var(--card);border:1px solid var(--border);border-radius:14px;padding:16px 18px;min-width:0}
.c3{grid-column:span 3}.c4{grid-column:span 4}.c6{grid-column:span 6}.c12{grid-column:span 12}
@media(max-width:800px){.c3,.c4,.c6{grid-column:span 12}}
h2{font-size:14px;margin:0 0 10px;color:var(--muted);text-transform:uppercase;letter-spacing:.04em}
.kpi{font-size:34px;font-weight:700}.kpi small{display:block;font-size:13px;font-weight:400;color:var(--muted)}
.high{color:var(--high)}.medium{color:var(--medium)}.low{color:var(--low)}
.row{display:grid;grid-template-columns:minmax(80px,45%) 1fr auto;gap:8px;align-items:center;margin:6px 0;font-size:14px}
.row span.name{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.track{background:var(--border);border-radius:99px;height:10px;overflow:hidden}.fill{height:100%;background:var(--bar);border-radius:99px}
.timeline{display:flex;align-items:flex-end;gap:2px;height:150px;padding-top:6px}
.tbar{flex:1;background:var(--bar);border-radius:3px 3px 0 0;min-height:2px}
.axis{display:flex;justify-content:space-between;color:var(--muted);font-size:12px;margin-top:4px}
table{width:100%;border-collapse:collapse;font-size:14px}th,td{text-align:left;padding:7px 8px;border-bottom:1px solid var(--border);overflow-wrap:anywhere}
th{color:var(--muted);font-weight:600}.pill{font-weight:700;text-transform:uppercase;font-size:12px}.empty{color:var(--muted)}
</style></head><body>
<header><h1>Network Intrusion Detection Dashboard</h1><p class="sub" id="sub"></p></header>
<main>
 <div class="card c3"><h2>Total alerts</h2><div class="kpi" id="kTotal"></div></div>
 <div class="card c3"><h2>High</h2><div class="kpi high" id="kHigh"></div></div>
 <div class="card c3"><h2>Medium</h2><div class="kpi medium" id="kMed"></div></div>
 <div class="card c3"><h2>Low</h2><div class="kpi low" id="kLow"></div></div>
 <div class="card c12"><h2 id="tlTitle">Alerts over time</h2><div class="timeline" id="timeline"></div><div class="axis"><span id="axStart"></span><span id="axEnd"></span></div></div>
 <div class="card c6"><h2>Top triggered rules</h2><div id="sigs"></div></div>
 <div class="card c6"><h2>Top source addresses</h2><div id="srcs"></div></div>
 <div class="card c12"><h2>Most recent alerts</h2><table><thead><tr><th>Time (UTC)</th><th>Severity</th><th>Rule</th><th>Source</th><th>Destination</th><th>Proto</th></tr></thead><tbody id="recent"></tbody></table></div>
</main>
<script>
const D = __DATA__;
const $ = id => document.getElementById(id);
function el(tag, text, cls){ const e = document.createElement(tag); if (text !== undefined) e.textContent = text; if (cls) e.className = cls; return e; }

$('sub').textContent = 'Generated ' + D.generated;
$('kTotal').textContent = D.total; $('kHigh').textContent = D.severity.high;
$('kMed').textContent = D.severity.medium; $('kLow').textContent = D.severity.low;

function bars(target, items){
  target.replaceChildren();
  if (!items.length){ target.appendChild(el('p', 'No data', 'empty')); return; }
  const max = Math.max(...items.map(i => i.count));
  items.forEach(i => {
    const row = el('div', undefined, 'row');
    const name = el('span', i.name, 'name'); name.title = i.name;
    const track = el('div', undefined, 'track'); const fill = el('div', undefined, 'fill');
    fill.style.width = (i.count / max * 100) + '%'; track.appendChild(fill);
    row.append(name, track, el('span', String(i.count)));
    target.appendChild(row);
  });
}
bars($('sigs'), D.signatures); bars($('srcs'), D.sources);

const tl = $('timeline');
if (D.timeline.length){
  const max = Math.max(...D.timeline.map(t => t.count));
  D.timeline.forEach(t => {
    const b = el('div', undefined, 'tbar'); b.style.height = (t.count / max * 100) + '%';
    b.title = t.label + ' UTC: ' + t.count + ' alerts'; tl.appendChild(b);
  });
  $('axStart').textContent = D.timeline[0].label; $('axEnd').textContent = D.timeline[D.timeline.length - 1].label;
  $('tlTitle').textContent = 'Alerts over time (' + D.bucket_minutes + ' min buckets)';
} else { tl.appendChild(el('p', 'No alerts', 'empty')); }

const body = $('recent');
if (!D.recent.length){ const tr = el('tr'); const td = el('td', 'No alerts', 'empty'); td.colSpan = 6; tr.appendChild(td); body.appendChild(tr); }
D.recent.forEach(r => {
  const tr = el('tr');
  tr.append(el('td', r.time), el('td', r.severity, 'pill ' + r.severity), el('td', r.signature), el('td', r.src), el('td', r.dst), el('td', r.proto));
  body.appendChild(tr);
});
</script></body></html>
"""


def render_html(summary: dict) -> str:
    return TEMPLATE.replace("__DATA__", safe_json(summary))


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Create an HTML dashboard from Suricata EVE alerts.")
    p.add_argument("--eve", default="/var/log/suricata/eve.json", help="path to eve.json")
    p.add_argument("-o", "--output", default="dashboard.html")
    args = p.parse_args(argv)
    try:
        alerts = list(read_alerts(args.eve))
    except FileNotFoundError:
        print(f"File not found: {args.eve}", file=sys.stderr)
        return 1
    html = render_html(build_summary(alerts))
    with open(args.output, "w", encoding="utf-8") as handle:
        handle.write(html)
    print(f"Dashboard for {len(alerts)} alerts written to {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
