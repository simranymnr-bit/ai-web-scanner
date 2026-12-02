"""Security header and cookie flag checks on the crawled pages."""

import re
from urllib.parse import urlsplit

from wsscan.checks import empty_finding

VERSION = re.compile(r"\d+\.\d+")


def _missing_headers(resp, https):
    headers = resp.headers
    missing = []
    csp = headers.get("content-security-policy", "")
    if not csp:
        missing.append("content-security-policy")
    if "x-frame-options" not in headers and "frame-ancestors" not in csp.lower():
        missing.append("x-frame-options")
    if headers.get("x-content-type-options", "").lower() != "nosniff":
        missing.append("x-content-type-options")
    if "referrer-policy" not in headers:
        missing.append("referrer-policy")
    if "permissions-policy" not in headers:
        missing.append("permissions-policy")
    if https and "strict-transport-security" not in headers:
        missing.append("strict-transport-security")
    return missing


def check_headers(pages):
    """One finding per missing header per scan, noting how many pages lacked it."""
    html_pages = {url: r for url, r in pages.items() if r.is_html}
    counts, first_page = {}, {}
    for url, resp in html_pages.items():
        https = urlsplit(url).scheme == "https"
        problems = _missing_headers(resp, https)
        for name in ("server", "x-powered-by"):
            if VERSION.search(resp.headers.get(name, "")):
                problems.append("version-disclosure")
        for problem in set(problems):
            counts[problem] = counts.get(problem, 0) + 1
            first_page.setdefault(problem, url)
    findings = []
    for problem, count in sorted(counts.items()):
        url = first_page[problem]
        findings.append(empty_finding(
            check="header", page=urlsplit(url).path, param=problem, location="header",
            method="GET", url=url, probe=f"header:{problem}", content_is_html=1,
            status=html_pages[url].status, base_status=html_pages[url].status, strict=1,
            detail=f"{count} of {len(html_pages)} pages",
        ))
    return findings


def parse_set_cookie(raw):
    parts = [p.strip() for p in raw.split(";")]
    name = parts[0].split("=", 1)[0].strip()
    attrs = {p.split("=", 1)[0].strip().lower() for p in parts[1:] if p}
    return name, attrs


def check_cookies(set_cookie_log):
    """One finding per cookie per missing flag. Secure is only expected over HTTPS."""
    findings, seen = [], set()
    for url, raw in set_cookie_log:
        name, attrs = parse_set_cookie(raw)
        https = urlsplit(url).scheme == "https"
        wanted = ["httponly", "samesite"] + (["secure"] if https else [])
        for flag in wanted:
            key = (name, flag)
            if flag in attrs or key in seen:
                continue
            seen.add(key)
            findings.append(empty_finding(
                check="cookie", page=urlsplit(url).path, param=name, location="cookie",
                method="GET", url=url, probe=f"cookie:{flag}", strict=1,
                detail=f"cookie {name} set without {flag}",
            ))
    return findings
