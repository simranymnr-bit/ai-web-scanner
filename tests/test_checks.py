from wsscan.checks import headers, sqli, xss
from wsscan.crawler import Crawler, link_target


def _target(url, page):
    return link_target(f"{url}{page}", f"{url}/")


def test_xss_raw_reflection_is_strict(client_for, testapp_url):
    findings = xss.check_target(client_for("low"), _target(testapp_url, "/search?q=hello"), "q")
    assert len(findings) == len(xss.PROBES)
    strict = [f for f in findings if f["strict"]]
    assert strict and all(f["context"] == "html" and f["raw_special"] for f in strict)


def test_xss_encoded_reflection_is_not_strict(client_for, testapp_url):
    findings = xss.check_target(client_for("impossible"), _target(testapp_url, "/search?q=hello"), "q")
    assert findings and not any(f["strict"] for f in findings)
    assert any(f["encoded_special"] for f in findings)
    # Inside a JSON-encoded script string only the harmless single quote comes back
    # raw: the strict rule flags it, which is the kind of false alarm the model should learn.
    script = xss.check_target(client_for("low"), _target(testapp_url, "/profile?tab=home"), "tab")
    assert script and all(f["context"] == "script" for f in script)
    assert {f["probe"] for f in script if f["strict"]} == {"xss:attr_break_single"}


def test_sqli_database_error_is_detected(client_for, testapp_url):
    findings = sqli.check_target(client_for("low"), _target(testapp_url, "/item?id=1"), "id")
    assert any(f["strict"] and f["db_error_family"] == "sqlite" for f in findings)
    generic = sqli.check_target(client_for("low"), _target(testapp_url, "/sort?order=name"), "order")
    assert generic and all(f["status_5xx"] and not f["strict"] for f in generic)


def test_sqli_safe_page_gives_no_strict_finding(client_for, testapp_url):
    findings = sqli.check_target(client_for("impossible"), _target(testapp_url, "/item?id=1"), "id")
    assert not any(f["strict"] for f in findings)
    assert sqli.check_target(client_for("impossible"), _target(testapp_url, "/sort?order=name"), "order") == []


def test_missing_headers_and_version_are_reported(client_for, testapp_url):
    client = client_for()
    crawler = Crawler(client, max_pages=5)
    crawler.crawl(testapp_url + "/")
    probes = {f["probe"] for f in headers.check_headers(crawler.pages)}
    assert "header:content-security-policy" in probes
    assert "header:version-disclosure" in probes
    assert "header:x-content-type-options" not in probes   # the test app sends nosniff
    assert "header:strict-transport-security" not in probes  # only expected over HTTPS


def test_cookie_flags_are_checked():
    log = [("http://127.0.0.1/", "sid=abc; Path=/"),
           ("http://127.0.0.1/", "prefs=x; HttpOnly; Path=/"),
           ("http://127.0.0.1/", "good=1; HttpOnly; SameSite=Lax")]
    found = {(f["param"], f["probe"]) for f in headers.check_cookies(log)}
    assert found == {("sid", "cookie:httponly"), ("sid", "cookie:samesite"), ("prefs", "cookie:samesite")}
