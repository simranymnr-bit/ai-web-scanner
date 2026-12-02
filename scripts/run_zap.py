"""Run OWASP ZAP against the same targets as wsscan, under the same conditions.

For each target in the config:
  * wsscan's own client logs in, and ZAP is given that session cookie (plus the
    security-level cookie) on every request, so both tools use the same login
    session and security level;
  * ZAP's context excludes the same pages wsscan never touches;
  * the pages wsscan reaches without crawling (extra_urls, extra_forms) are
    sent to ZAP with its requestor job so that both tools scan the same pages;
  * the active scan policy only enables Reflected XSS (40012) and SQL
    Injection (40018); import keeps only the alert types in wsscan/zap.py.

ZAP runs in Docker on the lab network, so it reaches the apps by service name.
The scan time is the time ZAP reports for its spider, passive and active jobs.

    python scripts/run_zap.py --config config/lab.yaml [--only dvwa] [--runs 3]
"""

import argparse
import logging
import re
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlencode, urljoin, urlsplit

import pandas as pd
import yaml
from requests.utils import requote_uri

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from wsscan import scanner  # noqa: E402
from wsscan.client import HttpClient  # noqa: E402
from wsscan.crawler import DEFAULT_SKIP  # noqa: E402
from wsscan.keys import load_keys  # noqa: E402
from wsscan.zap import import_zap_json  # noqa: E402

log = logging.getLogger("run_zap")
IMAGE = "zaproxy/zap-stable"
NETWORK = "simranproject_default"
JOB_TIME = re.compile(r"Job (spider|passiveScan-wait|activeScan) finished, time taken: (\d+):(\d+):(\d+)")


def session_cookie_header(target):
    """Log in with wsscan's client and return the Cookie header ZAP should send."""
    client = HttpClient(target["start_url"], forced_cookies=target.get("cookies"))
    if target.get("login"):
        scanner.login(client, {**target["login"], "start_url": target["start_url"]})
    cookies = {c.name: c.value for c in client.session.cookies}
    cookies.update(target.get("cookies") or {})
    return "; ".join(f"{k}={v}" for k, v in cookies.items())


def to_zap(url, target):
    """Rewrite a 127.0.0.1 URL to the service address ZAP uses on the lab network."""
    local = urlsplit(target["start_url"])
    return url.replace(f"{local.scheme}://{local.netloc}", target["zap_base"], 1)


def build_plan(target, cookie_header, report_name):
    base = target["zap_base"]
    start = to_zap(target["start_url"], target)
    host_re = re.escape(base)
    excludes = [f"{host_re}.*{p}.*" for p in DEFAULT_SKIP + list(target.get("skip", []))]
    requests = [{"url": requote_uri(to_zap(urljoin(target["start_url"], u), target)), "method": "GET"}
                for u in target.get("extra_urls", [])]
    for form in target.get("extra_forms", []):
        requests.append({"url": to_zap(urljoin(target["start_url"], form["action"]), target),
                         "method": form.get("method", "POST").upper(),
                         "headers": ["Content-Type: application/x-www-form-urlencoded"],
                         "data": urlencode({k: str(v) for k, v in form["fields"].items()})})
    jobs = [
        {"type": "replacer", "rules": [{
            "description": "same session and security level as wsscan", "url": ".*",
            "matchType": "req_header", "matchString": "Cookie", "matchRegex": False,
            "replacementString": cookie_header}]},
    ]
    if requests:
        jobs.append({"type": "requestor", "requests": requests})
    jobs += [
        {"type": "spider", "parameters": {"context": "lab", "url": start, "maxDuration": 5,
                                          "maxDepth": target.get("max_depth", 3)}},
        {"type": "passiveScan-wait", "parameters": {"maxDuration": 5}},
        {"type": "activeScan", "parameters": {"context": "lab", "maxScanDurationInMins": 20},
         "policyDefinition": {"defaultStrength": "medium", "defaultThreshold": "off", "rules": [
             {"id": 40012, "name": "Cross Site Scripting (Reflected)", "strength": "medium", "threshold": "medium"},
             {"id": 40018, "name": "SQL Injection", "strength": "medium", "threshold": "medium"}]}},
        {"type": "passiveScan-wait", "parameters": {"maxDuration": 5}},
        {"type": "report", "parameters": {"template": "traditional-json", "reportDir": "/zap/wrk",
                                          "reportFile": report_name}},
    ]
    return {"env": {"contexts": [{"name": "lab", "urls": [start],
                                  "includePaths": [f"{host_re}.*"], "excludePaths": excludes}],
                    "parameters": {"failOnError": True, "progressToStdout": True}},
            "jobs": jobs}


def run_target(target, work_dir, run):
    name = f"zap-{target['app']}-{target.get('level', 'default')}-run{run}"
    plan = build_plan(target, session_cookie_header(target), name)
    (work_dir / f"{name}.yaml").write_text(yaml.safe_dump(plan, sort_keys=False))
    cmd = ["docker", "run", "--rm", "--network", NETWORK, "-v", f"{work_dir}:/zap/wrk:rw",
           IMAGE, "zap.sh", "-cmd", "-config", "start.checkForUpdates=false",
           "-autorun", f"/zap/wrk/{name}.yaml"]
    out = subprocess.run(cmd, capture_output=True, text=True)
    (work_dir / f"{name}.log").write_text(out.stdout + out.stderr)
    seconds = sum(int(h) * 3600 + int(m) * 60 + int(s)
                  for _, h, m, s in JOB_TIME.findall(out.stdout + out.stderr))
    report = work_dir / f"{name}.json"
    if not report.exists():
        raise RuntimeError(f"ZAP produced no report for {name}; see {work_dir / (name + '.log')}")
    return report, seconds


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", default="config/lab.yaml")
    parser.add_argument("--only")
    parser.add_argument("--runs", type=int)
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    cfg = yaml.safe_load(Path(args.config).read_text())
    data_dir = ROOT / cfg.get("data_dir", "data")
    work_dir = ROOT / cfg.get("results_dir", "results") / "zap"
    work_dir.mkdir(parents=True, exist_ok=True)
    work_dir.chmod(0o777)  # ZAP runs as a non-root user inside its container
    keys = load_keys(ROOT / cfg.get("answer_keys", "answer_keys"))
    runs = args.runs or cfg.get("runs", 1)
    stats = []
    for target in cfg["targets"]:
        if args.only and target["app"] != args.only:
            continue
        level = target.get("level", "default")
        times = []
        for run in range(1, runs + 1):
            report, seconds = run_target(target, work_dir, run)
            times.append(seconds)
            stats.append({"app": target["app"], "level": level, "run": run, "seconds": seconds})
            log.info("ZAP %s/%s run %d: %ds", target["app"], level, run, seconds)
            if run == 1:
                first_report = report
        findings = import_zap_json(first_report, target["app"], level, keys, sum(times) / len(times))
        findings.to_csv(data_dir / f"zap_findings_{target['app']}_{level}.csv", index=False)
        log.info("ZAP %s/%s: %d alerts kept", target["app"], level, len(findings))
    stats_file = work_dir / "zap_scan_stats.csv"
    new = pd.DataFrame(stats)
    if args.only and stats_file.exists():
        new = pd.concat([pd.read_csv(stats_file).query("app != @args.only"), new])
    new.to_csv(stats_file, index=False)


if __name__ == "__main__":
    main()
