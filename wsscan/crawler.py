"""Small same-site crawler that collects testable links and forms."""

import re
from collections import deque
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urldefrag, urljoin, urlsplit, urlunsplit

from bs4 import BeautifulSoup

from wsscan.client import OffHostRequestError, RequestLimitReached

# Pages that change passwords, upload files, run commands, reset data or end the session.
DEFAULT_SKIP = [
    r"logout", r"logoff", r"signout", r"setup", r"security\.php", r"csrf", r"captcha",
    r"upload", r"exec", r"passw", r"delete", r"reset", r"/run\b", r"command", r"\bcmd\b",
]
TOKEN_NAME = re.compile(r"token|csrf|nonce|authenticity", re.I)
TESTABLE_INPUTS = {"text", "search", "email", "url", "tel", "number", ""}
DEFAULT_VALUE = "1"


@dataclass
class Target:
    """A place where test input can be sent: a link with parameters or a form."""
    kind: str                  # "link" or "form"
    page_url: str              # page the target was found on
    method: str                # GET or POST
    action: str                # absolute URL without query string
    defaults: dict             # parameter -> default value
    testable: list             # parameters that may be tested
    token_fields: list = field(default_factory=list)

    @property
    def location(self) -> str:
        return "form" if self.kind == "form" else "query"

    def signature(self):
        return (self.method, self.action, tuple(sorted(self.defaults)))

    def values(self, client):
        """Current values to send. Hidden tokens are fetched again before every probe."""
        values = dict(self.defaults)
        if self.token_fields:
            page = client.get(self.page_url)
            for form in parse_forms(page.text, page.url):
                if form.signature() == self.signature():
                    for name in self.token_fields:
                        values[name] = form.defaults.get(name, values.get(name, ""))
                    break
        return values

    def send(self, client, values):
        if self.method == "POST":
            return client.post(self.action, data=values)
        return client.get(self.action, params=values)


def strip_query(url):
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))


def parse_forms(html, page_url):
    soup = BeautifulSoup(html, "html.parser")
    forms = []
    for form in soup.find_all("form"):
        action = urljoin(page_url, urldefrag(form.get("action") or "")[0] or page_url)
        method = (form.get("method") or "GET").upper()
        method = "POST" if method == "POST" else "GET"
        defaults, testable, tokens = {}, [], []
        # Keep any query string in the action as fixed defaults.
        for name, value in parse_qsl(urlsplit(action).query, keep_blank_values=True):
            defaults[name] = value
        submit_seen = False
        for field_ in form.find_all(["input", "select", "textarea", "button"]):
            name = field_.get("name")
            if not name:
                continue
            tag = field_.name
            ftype = (field_.get("type") or ("submit" if tag == "button" else "")).lower()
            if tag == "input" and ftype in ("password", "file"):
                continue  # never tested, never sent
            if ftype in ("submit", "image"):
                if not submit_seen:  # only the first submit button, like a browser click
                    defaults[name] = field_.get("value", name)
                    submit_seen = True
                continue
            if ftype in ("reset", "button"):
                continue
            if ftype in ("checkbox", "radio"):
                if field_.has_attr("checked"):
                    defaults[name] = field_.get("value", "on")
                continue
            if tag == "select":
                option = field_.find("option", selected=True) or field_.find("option")
                defaults[name] = option.get("value", option.text) if option else DEFAULT_VALUE
                testable.append(name)
            elif tag == "textarea":
                defaults[name] = field_.text or DEFAULT_VALUE
                testable.append(name)
            elif ftype == "hidden":
                defaults[name] = field_.get("value", "")
                if TOKEN_NAME.search(name):
                    tokens.append(name)
            elif ftype in TESTABLE_INPUTS:
                defaults[name] = field_.get("value") or DEFAULT_VALUE
                testable.append(name)
        if testable:
            forms.append(Target("form", page_url, method, strip_query(action),
                                defaults, testable, tokens))
    return forms


def link_target(url, page_url):
    params = dict(parse_qsl(urlsplit(url).query, keep_blank_values=True))
    if not params:
        return None
    defaults = {k: (v or DEFAULT_VALUE) for k, v in params.items()}
    return Target("link", page_url, "GET", strip_query(url), defaults, list(defaults))


class Crawler:
    def __init__(self, client, max_depth=3, max_pages=60, skip_patterns=None):
        self.client = client
        self.max_depth = max_depth
        self.max_pages = max_pages
        self.skip = [re.compile(p, re.I) for p in DEFAULT_SKIP + list(skip_patterns or [])]
        self.pages = {}     # url -> Response
        self.targets = []

    def should_skip(self, url):
        path = urlsplit(url).path + ("?" + urlsplit(url).query if urlsplit(url).query else "")
        return any(p.search(path) for p in self.skip)

    def _add_target(self, target, seen):
        if target and target.signature() not in seen and not self.should_skip(target.action):
            seen.add(target.signature())
            self.targets.append(target)

    def crawl(self, start_url, extra_urls=()):
        queue = deque([(start_url, 0)] + [(u, 0) for u in extra_urls])
        visited, seen = set(), set()
        while queue and len(self.pages) < self.max_pages:
            url, depth = queue.popleft()
            url = urldefrag(url)[0]
            if url in visited or self.should_skip(url):
                continue
            visited.add(url)
            try:
                resp = self.client.get(url)
            except OffHostRequestError:
                continue
            except RequestLimitReached:
                break
            self.pages[url] = resp
            self._add_target(link_target(url, url), seen)
            if not resp.is_html:
                continue
            for form in parse_forms(resp.text, resp.url):
                self._add_target(form, seen)
            if depth >= self.max_depth:
                continue
            soup = BeautifulSoup(resp.text, "html.parser")
            for a in soup.find_all("a", href=True):
                link = urldefrag(urljoin(resp.url, a["href"]))[0]
                if urlsplit(link).netloc.lower() != self.client.netloc:
                    continue
                self._add_target(link_target(link, resp.url), seen)
                if link not in visited:
                    queue.append((link, depth + 1))
        return self.targets
