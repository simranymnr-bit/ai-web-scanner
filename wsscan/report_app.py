"""One simple report page that lists the scored findings, highest risk first."""

import pandas as pd
from flask import Flask, render_template_string, request

from wsscan.scoring import report_rows

PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>wsscan report</title>
<style>
 body{font-family:system-ui,sans-serif;margin:24px;color:#1d2330;background:#fff}
 h1{font-size:22px;margin:0 0 4px} p.sub{color:#5b6475;margin:0 0 16px}
 form{margin-bottom:12px} select{padding:4px}
 table{border-collapse:collapse;width:100%;font-size:14px}
 th,td{border-bottom:1px solid #e3e6ec;padding:8px;text-align:left;vertical-align:top}
 th{background:#f5f6f8} td.num{font-variant-numeric:tabular-nums}
 .risk{font-weight:600;padding:2px 8px;border-radius:10px;font-size:12px}
 .high{background:#fde2e1;color:#a4161a} .medium{background:#fff1d6;color:#8a5300}
 .low{background:#e4f2e7;color:#1e6b34}
 code{font-size:12px;overflow-wrap:anywhere}
</style></head><body>
<h1>Scan report</h1>
<p class="sub">{{ rows|length }} findings &middot; model: {{ model }} &middot; sorted by risk (severity &times; probability that the finding is real)</p>
<form method="get">Application:
 <select name="app" onchange="this.form.submit()">
  <option value="">all</option>
  {% for a in apps %}<option value="{{a}}" {% if a==app %}selected{% endif %}>{{a}}</option>{% endfor %}
 </select></form>
<table><thead><tr><th>Risk</th><th>Probability</th><th>Type</th><th>Application / level</th>
<th>Page</th><th>Parameter</th><th>How to fix</th></tr></thead><tbody>
{% for r in rows %}<tr>
 <td><span class="risk {{r.risk_level}}">{{r.risk_level}}</span></td>
 <td class="num">{{ '%.2f'|format(r.probability) }}</td>
 <td>{{ r.probe if r.check in ('header','cookie') else r.check|upper }}</td>
 <td>{{ r.app }} / {{ r.level }}</td><td><code>{{ r.page }}</code></td>
 <td><code>{{ r.param }}</code></td><td>{{ r.advice }}</td></tr>
{% endfor %}</tbody></table></body></html>"""


def create_app(scored_csv):
    app = Flask(__name__)
    scored = pd.read_csv(scored_csv, keep_default_na=False, na_values=[""])
    rows_all = report_rows(scored)

    @app.route("/")
    def index():
        selected = request.args.get("app", "")
        rows = rows_all[rows_all["app"] == selected] if selected else rows_all
        return render_template_string(
            PAGE, rows=list(rows.itertuples()), apps=sorted(rows_all["app"].unique()),
            app=selected, model=scored["model"].iloc[0] if len(scored) else "-",
        )

    return app
