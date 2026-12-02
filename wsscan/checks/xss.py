"""Reflected XSS check using harmless marker strings (no scripts, no event handlers)."""

import secrets
from urllib.parse import urlsplit

from wsscan.checks import empty_finding

# Each probe is a template; {m} is replaced by a unique marker such as "wsx3fa9c1".
PROBES = {
    "plain": "{m}",
    "quotes_angles": "{m}'\"<>",
    "in_tag": "<{m}>",
    "upper_tag": "<{M}>",
    "close_tag": "</{m}>",
    "angles_only": "{m}<>",
    "attr_break_double": "\"{m}=\"x",
    "attr_break_single": "'{m}='x",
}
SPECIALS = set("<>\"'")


def make_probe(name):
    marker = "wsx" + secrets.token_hex(4)
    value = PROBES[name].format(m=marker, M=marker.upper())
    return marker if name != "upper_tag" else marker.upper(), value


def context_at(body, pos):
    """Where in the page the reflection starts: html, attribute, script or comment."""
    before = body[:pos].lower()
    if before.rfind("<!--") > before.rfind("-->"):
        return "comment"
    if before.rfind("<script") > before.rfind("</script"):
        return "script"
    if before.rfind("<") > before.rfind(">"):
        return "attribute"
    return "html"


def analyse(body, marker, value, is_html):
    """Describe how a probe value came back in a response body."""
    count = body.count(marker)
    has_specials = bool(SPECIALS & set(value))
    raw = has_specials and value in body
    # The marker came back but the special characters did not come back unchanged:
    # they were encoded (HTML entities, JSON or URL escapes) or removed.
    encoded = has_specials and not raw and count > 0
    if raw:
        pos = body.find(value)
    elif count:
        pos = body.find(marker)
    else:
        pos = -1
    return {
        "reflected": int(count > 0),
        "raw_special": int(raw),
        "encoded_special": int(encoded),
        "reflection_count": count,
        "context": context_at(body, pos) if pos >= 0 else "none",
        "strict": int(raw and is_html),
    }


def check_target(client, target, param):
    """Send the eight probes to one parameter. Every reflection is a candidate."""
    findings = []
    base = target.send(client, target.values(client))
    for name in PROBES:
        marker, value = make_probe(name)
        values = target.values(client)
        values[param] = value
        resp = target.send(client, values)
        result = analyse(resp.text, marker, value, resp.is_html)
        if not result["reflected"]:
            continue
        findings.append(empty_finding(
            check="xss", page=urlsplit(target.action).path, param=param,
            location=target.location, method=target.method, url=target.action,
            probe=f"xss:{name}", content_is_html=int(resp.is_html),
            status=resp.status, base_status=base.status,
            status_changed=int(resp.status != base.status), status_5xx=int(resp.status >= 500),
            len_change_ratio=abs(len(resp.text) - len(base.text)) / max(len(base.text), 1),
            time_delta=resp.elapsed - base.elapsed, detail=value, **result,
        ))
    return findings
