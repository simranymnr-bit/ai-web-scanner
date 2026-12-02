"""Class demo website: the whole project on one page, driven from the browser.

    python demo/app.py              -> http://127.0.0.1:8050

It starts the test application on port 5055 (unless it is already running),
lets you send the attacks by hand at each security level, runs the safety
guard, the scanner pipeline and the tests, and shows the saved lab results and
report page. The live scan only writes to data_testapp/ and results_testapp/,
never to the real results in data/ and results/.
"""

import argparse
import logging
import math
import subprocess
import sys
import threading
from pathlib import Path

import pandas as pd
from flask import Flask, Response, jsonify, render_template, request, send_from_directory
from werkzeug.middleware.dispatcher import DispatcherMiddleware
from werkzeug.serving import make_server

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from testapp.app import create_app as create_testapp  # noqa: E402
from wsscan.report_app import create_app as create_report  # noqa: E402
from wsscan.safety import UnsafeTargetError, ensure_safe_target  # noqa: E402
from wsscan.scoring import report_rows  # noqa: E402

log = logging.getLogger("demo")
TESTAPP_PORT = 5055
LEVELS = ("low", "medium", "impossible")
RESULTS = ROOT / "results"
DEMO_RESULTS = ROOT / "results_testapp"
METHOD_NAMES = {
    "report_all": "Report everything", "strict_rule": "Strict rule", "fixed_severity": "Fixed severity",
    "logistic_regression": "Logistic Regression", "random_forest": "Random Forest",
}


def read_csv(path):
    return pd.read_csv(path, keep_default_na=False, na_values=[""], dtype={"level": str})


def number(value, digits=2):
    """A float for JSON and the page, with NaN turned into None."""
    if value is None or (isinstance(value, float) and math.isnan(value)):
        return None
    return round(float(value), digits)


def pooled_metrics(path):
    """One row per method, pooled over everything that was held out."""
    if not path.exists():
        return []
    m = read_csv(path)
    m = m[m["held_out"] == "all"]
    return [{"key": r.method, "method": METHOD_NAMES.get(r.method, r.method), "n": int(r.n),
             "n_real": int(r.n_real), "precision": number(r.precision), "recall": number(r.recall),
             "f1": number(r.f1), "fpr": number(r.false_positive_rate),
             "key_coverage": number(r.key_coverage)} for r in m.itertuples()]


def lab_summary():
    group = pooled_metrics(RESULTS / "metrics_app_level.csv")
    stratified = {r["key"]: r for r in pooled_metrics(RESULTS / "metrics_stratified.csv")}
    for row in group:
        row["f1_stratified"] = stratified.get(row["key"], {}).get("f1")
    zap = []
    if (RESULTS / "zap_metrics.csv").exists():
        for r in read_csv(RESULTS / "zap_metrics.csv").itertuples():
            zap.append({"tool": r.tool.replace("Prototype", "wsscan").replace("strict_rule", "strict rule")
                        .replace("random_forest", "Random Forest"),
                        "reported": int(r.findings_reported), "precision": number(r.precision),
                        "recall": number(r.recall_answer_key), "f1": number(r.f1),
                        "seconds": number(r.scan_seconds, 0)})
    apps = []
    if (RESULTS / "scan_stats.csv").exists():
        stats = read_csv(RESULTS / "scan_stats.csv")
        apps = [f"{a} ({l})" if l != "default" else a
                for a, l in stats[["app", "level"]].drop_duplicates().itertuples(index=False)]
    headline = {}
    by_method = {r["key"]: r for r in group}
    if by_method:
        everything = by_method["report_all"]
        headline["findings"] = everything["n"]
        headline["false_share"] = round(100 * (1 - everything["n_real"] / everything["n"]))
    tools = {z["tool"]: z for z in zap}
    if "OWASP ZAP" in tools and "wsscan (Random Forest)" in tools:
        ours, theirs = tools["wsscan (Random Forest)"], tools["OWASP ZAP"]
        headline.update(our_f1=ours["f1"], zap_f1=theirs["f1"],
                        speedup=round(theirs["seconds"] / ours["seconds"]) if ours["seconds"] else None)
    return {"methods": group, "zap": zap, "apps": apps, "headline": headline}


def top_findings(scored_csv, limit=12):
    rows = report_rows(read_csv(scored_csv)).head(limit)
    return [{"risk": r.risk_level, "probability": number(r.probability),
             "type": r.probe if r.check in ("header", "cookie") else r.check.upper(),
             "level": r.level, "page": r.page, "param": r.param} for r in rows.itertuples()]


def run_python(*args, timeout=300):
    out = subprocess.run([sys.executable, *args], cwd=ROOT, capture_output=True, text=True, timeout=timeout)
    return out.returncode, (out.stdout + out.stderr).strip()


def start_testapp():
    """Serve the test application on its usual port so the scanner can reach it."""
    try:
        server = make_server("127.0.0.1", TESTAPP_PORT, create_testapp(), threaded=True)
    except OSError:
        log.info("Port %d is in use: assuming the test app is already running there", TESTAPP_PORT)
        return
    threading.Thread(target=server.serve_forever, daemon=True).start()
    log.info("Test app running on http://127.0.0.1:%d", TESTAPP_PORT)


def create_app():
    app = Flask(__name__)
    lab = create_testapp().test_client(use_cookies=False)

    @app.route("/")
    def index():
        return render_template("demo.html", lab=lab_summary(), has_report=(RESULTS / "scored_findings.csv").exists())

    @app.route("/figures/<path:name>")
    def figures(name):
        return send_from_directory(ROOT / "figures", name)

    @app.route("/lab/<level>/<path:path>")
    def lab_page(level, path):
        """A test app page at the chosen security level, as the browser would get it."""
        level = level if level in LEVELS else "low"
        resp = lab.get("/" + path, query_string=request.query_string.decode(),
                       headers={"Cookie": f"security={level}"})
        return Response(resp.get_data(), resp.status_code, content_type=resp.content_type)

    @app.route("/api/safety")
    def safety():
        url = request.args.get("url", "").strip()
        try:
            ensure_safe_target(url)
        except UnsafeTargetError as exc:
            return jsonify(allowed=False, message=str(exc))
        return jsonify(allowed=True, message=f"{url} is a local or private address, so it may be scanned.")

    @app.route("/api/scan", methods=["POST"])
    def scan():
        code, output = run_python("-m", "wsscan", "pipeline", "--config", "config/testapp.yaml")
        ok = code == 0 and (DEMO_RESULTS / "scored_findings.csv").exists()
        return jsonify(ok=ok, log=output,
                       metrics=pooled_metrics(DEMO_RESULTS / "metrics_app_level.csv") if ok else [],
                       findings=top_findings(DEMO_RESULTS / "scored_findings.csv") if ok else [])

    @app.route("/api/tests", methods=["POST"])
    def tests():
        code, output = run_python("-m", "pytest", "-q", "-p", "no:cacheprovider", "--color=no")
        return jsonify(ok=code == 0, log=output)

    if (RESULTS / "scored_findings.csv").exists():
        app.wsgi_app = DispatcherMiddleware(app.wsgi_app, {"/report": create_report(RESULTS / "scored_findings.csv")})
    return app


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8050)
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    start_testapp()
    print(f"\n  Demo website: http://127.0.0.1:{args.port}\n")
    create_app().run(host="127.0.0.1", port=args.port)
