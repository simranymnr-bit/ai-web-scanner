"""Run one scan: log in, crawl, run the three groups of checks, collect candidates."""

import logging
import time
import uuid
from urllib.parse import urljoin

from wsscan.checks import headers, sqli, xss
from wsscan.client import HttpClient, OffHostRequestError, RequestLimitReached
from wsscan.crawler import Crawler, Target, parse_forms

log = logging.getLogger(__name__)


def login(client, cfg):
    """Log in with a normal HTML form. A hidden token on the form is read and sent back."""
    url = urljoin(cfg["start_url"], cfg["url"])
    page = client.get(url)
    forms = parse_forms(page.text, page.url)
    values = dict(forms[0].defaults) if forms else {}
    action = forms[0].action if forms else url
    values.update(cfg.get("fields", {}))
    resp = client.post(action, data=values)
    if 'type="password"' in resp.text.lower():
        log.warning("Login may have failed: a password field is still shown after logging in")
    return resp


def extra_form_targets(target_cfg):
    """Forms listed in the config, for pages whose forms are built by JavaScript."""
    targets = []
    for form in target_cfg.get("extra_forms", []):
        action = urljoin(target_cfg["start_url"], form["action"])
        defaults = {k: str(v) for k, v in form["fields"].items()}
        testable = [k for k in defaults if k not in form.get("fixed", [])]
        targets.append(Target("form", action, form.get("method", "POST").upper(), action, defaults, testable))
    return targets


def scan_once(target_cfg):
    client = HttpClient(
        target_cfg["start_url"],
        max_requests=target_cfg.get("max_requests", 5000),
        forced_cookies=target_cfg.get("cookies"),
    )
    start = time.perf_counter()
    if target_cfg.get("login"):
        login(client, {**target_cfg["login"], "start_url": target_cfg["start_url"]})
    crawler = Crawler(client, target_cfg.get("max_depth", 3), target_cfg.get("max_pages", 60),
                      target_cfg.get("skip", []))
    extra = [urljoin(target_cfg["start_url"], u) for u in target_cfg.get("extra_urls", [])]
    targets = crawler.crawl(target_cfg["start_url"], extra)
    targets += extra_form_targets(target_cfg)
    findings = []
    try:
        for target in targets:
            for param in target.testable:
                try:
                    findings += xss.check_target(client, target, param)
                    findings += sqli.check_target(client, target, param)
                except OffHostRequestError as exc:
                    log.info("Skipped %s on %s: %s", param, target.action, exc)
    except RequestLimitReached:
        log.warning("Request limit reached; results for %s are incomplete", target_cfg["app"])
    findings += headers.check_headers(crawler.pages)
    findings += headers.check_cookies(client.set_cookie_log)
    seconds = time.perf_counter() - start
    stats = {"pages": len(crawler.pages), "targets": len(targets),
             "requests": client.request_count, "candidates": len(findings), "seconds": seconds}
    return findings, stats


def scan(target_cfg, runs=1):
    """Scan a target `runs` times. Findings come from the first run; time is averaged."""
    all_stats, findings = [], None
    for run in range(runs):
        run_findings, stats = scan_once(target_cfg)
        stats.update(app=target_cfg["app"], level=target_cfg.get("level", "default"), run=run + 1)
        all_stats.append(stats)
        if findings is None:
            findings = run_findings
        log.info("%s/%s run %d: %d pages, %d requests, %d candidates, %.1fs",
                 stats["app"], stats["level"], run + 1, stats["pages"], stats["requests"],
                 stats["candidates"], stats["seconds"])
    scan_id = uuid.uuid4().hex[:8]
    for row in findings:
        row.update(scan_id=scan_id, app=target_cfg["app"], level=target_cfg.get("level", "default"))
    return findings, all_stats
