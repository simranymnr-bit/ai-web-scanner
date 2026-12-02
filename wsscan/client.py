"""HTTP client that stays on one host, limits requests and records cookies."""

import time
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

import requests

from wsscan.safety import ensure_safe_target


class OffHostRequestError(Exception):
    """Raised when a request (or redirect) would leave the starting host."""


class RequestLimitReached(Exception):
    """Raised when the scan has used up its request budget."""


@dataclass
class Response:
    url: str
    status: int
    headers: dict
    text: str
    elapsed: float
    set_cookies: list = field(default_factory=list)

    @property
    def is_html(self) -> bool:
        return "html" in self.headers.get("content-type", "").lower()


class HttpClient:
    def __init__(self, base_url, max_requests=5000, timeout=10.0, forced_cookies=None,
                 user_agent="wsscan/0.1 (MSc project, isolated lab only)"):
        ensure_safe_target(base_url)
        self.netloc = urlsplit(base_url).netloc.lower()
        self.max_requests = max_requests
        self.timeout = timeout
        self.forced_cookies = dict(forced_cookies or {})
        self.request_count = 0
        self.set_cookie_log = []  # list of (url, raw Set-Cookie header)
        self.session = requests.Session()
        self.session.headers["User-Agent"] = user_agent

    def _check_host(self, url):
        if urlsplit(url).netloc.lower() != self.netloc:
            raise OffHostRequestError(f"Blocked request to another host: {url}")

    def _send(self, method, url, params=None, data=None):
        self._check_host(url)
        if self.request_count >= self.max_requests:
            raise RequestLimitReached(f"Request limit of {self.max_requests} reached")
        self.request_count += 1
        # Forced cookies (e.g. DVWA's security level) replace any copy the server set.
        for cookie in list(self.session.cookies):
            if cookie.name in self.forced_cookies:
                self.session.cookies.clear(cookie.domain, cookie.path, cookie.name)
        return self.session.request(
            method, url, params=params, data=data, timeout=self.timeout,
            allow_redirects=False, cookies=self.forced_cookies or None,
        )

    def _keep_newest_cookie(self, raw):
        """Drop older copies of a cookie the server has just set again.

        A server can re-issue a cookie with a different domain attribute (DVWA
        does this for its session at the impossible level). Both copies would
        then be sent and the server would read the stale one.
        """
        name, _, value = raw.split(";", 1)[0].partition("=")
        for cookie in list(self.session.cookies):
            if cookie.name == name.strip() and cookie.value != value.strip():
                self.session.cookies.clear(cookie.domain, cookie.path, cookie.name)

    def request(self, method, url, params=None, data=None, max_redirects=5) -> Response:
        """Send a request, following redirects only while they stay on the same host."""
        start = time.perf_counter()
        set_cookies = []
        resp = self._send(method, url, params, data)
        for _ in range(max_redirects + 1):
            for raw in resp.raw.headers.getlist("Set-Cookie"):
                set_cookies.append(raw)
                self.set_cookie_log.append((resp.url, raw))
                self._keep_newest_cookie(raw)
            if not resp.is_redirect:
                break
            url = urljoin(resp.url, resp.headers["Location"])
            if resp.status_code in (301, 302, 303):
                method, data = "GET", None
            resp = self._send(method, url, data=data)
        elapsed = time.perf_counter() - start
        return Response(
            url=resp.url, status=resp.status_code,
            headers={k.lower(): v for k, v in resp.headers.items()},
            text=resp.text, elapsed=elapsed, set_cookies=set_cookies,
        )

    def get(self, url, params=None) -> Response:
        return self.request("GET", url, params=params)

    def post(self, url, data=None) -> Response:
        return self.request("POST", url, data=data)
