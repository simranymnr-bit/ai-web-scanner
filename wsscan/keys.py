"""Answer keys: the documented vulnerabilities of each test application."""

from pathlib import Path
from urllib.parse import urlsplit

import yaml


def normalise_page(page):
    path = urlsplit(page).path or "/"
    if path.endswith("/index.php"):
        path = path[: -len("index.php")]
    return path.rstrip("/") or "/"


class AnswerKey:
    def __init__(self, data):
        self.app = data["app"]
        self.levels = data.get("levels", ["default"])
        self.entries = []
        for e in data.get("entries") or []:
            self.entries.append({
                "page": normalise_page(e["page"]), "param": e["param"], "type": e["type"],
                "vulnerable_levels": e.get("vulnerable_levels", self.levels),
            })
        self.pages = {e["page"] for e in self.entries}

    def label(self, level, page, param, check):
        """1 = real, 0 = false alarm, None = page not in the key (check by hand)."""
        page = normalise_page(page)
        if page not in self.pages:
            return None
        for e in self.entries:
            if e["page"] == page and e["param"] == param and e["type"] == check:
                return int(level in e["vulnerable_levels"])
        return 0

    def known_vulnerabilities(self, level):
        """The (page, param, type) entries that are vulnerable at this level."""
        return {(e["page"], e["param"], e["type"]) for e in self.entries
                if level in e["vulnerable_levels"]}


def load_keys(directory):
    keys = {}
    for path in sorted(Path(directory).glob("*.yaml")):
        key = AnswerKey(yaml.safe_load(path.read_text()))
        keys[key.app] = key
    return keys
