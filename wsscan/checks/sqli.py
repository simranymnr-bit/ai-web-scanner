"""Error-based SQL injection check. Only characters that break a query are sent."""

import re
from urllib.parse import urlsplit

from wsscan.checks import empty_finding

PROBES = {
    "single_quote": "'",
    "double_quote": '"',
    "backslash": "\\",
    "quote_bracket": "')",
    "quote_double_quote": "'\"",
    "number_quote": "1'",
}

ERROR_PATTERNS = {
    "mysql": [r"You have an error in your SQL syntax", r"MySQL server version", r"MariaDB server version",
              r"Warning: mysqli?_", r"mysqli?_(?:fetch|query|num_rows)", r"com\.mysql\.jdbc"],
    "sqlite": [r"SQLITE_ERROR", r"sqlite3\.OperationalError", r"SQLite(?:Exception|/JDBCDriver)",
               r"unrecognized token:", r"near \".{0,40}\": syntax error"],
    "postgres": [r"PG::SyntaxError", r"PostgreSQL.{0,40}ERROR", r"pg_query\(\)",
                 r"unterminated quoted string at or near", r"org\.postgresql"],
    "mssql": [r"Unclosed quotation mark after the character string", r"Microsoft OLE DB Provider for SQL Server",
              r"\[SQL Server\]", r"System\.Data\.SqlClient", r"Incorrect syntax near"],
    "oracle": [r"ORA-\d{5}", r"Oracle error", r"quoted string not properly terminated"],
    "generic": [r"SQL syntax", r"syntax error at or near", r"unexpected end of SQL command",
                r"java\.sql\.SQLException", r"unexpected token:", r"malformed string:",
                r"SQLSTATE\[\w+\]"],
}
COMPILED = {family: [re.compile(p, re.I) for p in pats] for family, pats in ERROR_PATTERNS.items()}
LENGTH_CHANGE = 0.35


def error_family(body):
    for family, patterns in COMPILED.items():
        if any(p.search(body) for p in patterns):
            return family
    return "none"


def check_target(client, target, param):
    findings = []
    base = target.send(client, target.values(client))
    base_family = error_family(base.text)
    for name, probe in PROBES.items():
        values = target.values(client)
        values[param] = str(values.get(param, "")) + probe
        resp = target.send(client, values)
        family = error_family(resp.text)
        new_error = family != "none" and family != base_family
        server_error = resp.status >= 500 and base.status < 500
        ratio = abs(len(resp.text) - len(base.text)) / max(len(base.text), 1)
        if not (new_error or server_error or ratio > LENGTH_CHANGE):
            continue
        findings.append(empty_finding(
            check="sqli", page=urlsplit(target.action).path, param=param,
            location=target.location, method=target.method, url=target.action,
            probe=f"sqli:{name}", content_is_html=int(resp.is_html),
            status=resp.status, base_status=base.status,
            status_changed=int(resp.status != base.status), status_5xx=int(resp.status >= 500),
            len_change_ratio=ratio, time_delta=resp.elapsed - base.elapsed,
            db_error_family=family, new_db_error=int(new_error), strict=int(new_error),
            detail=probe,
        ))
    return findings
