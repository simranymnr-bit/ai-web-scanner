"""The three groups of checks and the fixed severity of each finding type."""

# Fixed severity (0-1) of each finding type. Used by the rule-based ranking
# and multiplied by the model's probability to give the risk score.
SEVERITY = {
    "xss": 0.8,
    "sqli": 1.0,
    "header:content-security-policy": 0.5,
    "header:x-frame-options": 0.4,
    "header:x-content-type-options": 0.3,
    "header:referrer-policy": 0.2,
    "header:permissions-policy": 0.2,
    "header:strict-transport-security": 0.4,
    "header:version-disclosure": 0.3,
    "cookie:httponly": 0.5,
    "cookie:secure": 0.5,
    "cookie:samesite": 0.4,
}


def severity_for(check, probe):
    if check in ("xss", "sqli"):
        return SEVERITY[check]
    return SEVERITY.get(probe, 0.3)


def empty_finding(**values):
    """All candidate findings share the same columns, whatever check made them."""
    row = {
        "check": "", "page": "", "param": "", "location": "", "method": "", "url": "",
        "probe": "", "reflected": 0, "raw_special": 0, "encoded_special": 0,
        "reflection_count": 0, "context": "none", "content_is_html": 0,
        "status": 0, "base_status": 0, "status_changed": 0, "status_5xx": 0,
        "len_change_ratio": 0.0, "time_delta": 0.0, "db_error_family": "none",
        "new_db_error": 0, "strict": 0, "severity": 0.0, "detail": "",
    }
    row.update(values)
    row["severity"] = severity_for(row["check"], row["probe"])
    return row
