"""Import OWASP ZAP reports and compare them with the prototype.

ZAP's alerts are converted to the same format as the prototype's findings and
labelled with the same answer key. Only alert types that match the
prototype's checks are kept.
"""

import json
from pathlib import Path
from urllib.parse import urlsplit

import numpy as np
import pandas as pd

from wsscan.evaluation import predicted
from wsscan.keys import normalise_page
from wsscan.labelling import label_findings

# ZAP plugin id -> (check, probe). Limit the ZAP scan policy to these rules.
ZAP_RULES = {
    "40012": ("xss", "xss:zap"),                                   # Cross Site Scripting (Reflected)
    "40018": ("sqli", "sqli:zap"),                                 # SQL Injection
    "10038": ("header", "header:content-security-policy"),
    "10020": ("header", "header:x-frame-options"),
    "10021": ("header", "header:x-content-type-options"),
    "10063": ("header", "header:permissions-policy"),
    "10035": ("header", "header:strict-transport-security"),
    "10036": ("header", "header:version-disclosure"),              # Server header version
    "10037": ("header", "header:version-disclosure"),              # X-Powered-By
    "10010": ("cookie", "cookie:httponly"),
    "10011": ("cookie", "cookie:secure"),
    "10054": ("cookie", "cookie:samesite"),
}


def import_zap_json(path, app, level, keys, seconds=None):
    """Read a ZAP 'Traditional JSON' report into labelled findings."""
    report = json.loads(Path(path).read_text())
    sites = report.get("site", [])
    sites = sites if isinstance(sites, list) else [sites]
    rows = []
    for site in sites:
        for alert in site.get("alerts", []):
            rule = ZAP_RULES.get(str(alert.get("pluginid")))
            if not rule:
                continue
            check, probe = rule
            for inst in alert.get("instances", []):
                uri = inst.get("uri", "")
                param = inst.get("param", "")
                if check == "header":
                    param = probe.split(":", 1)[1]
                rows.append({"app": app, "level": level, "check": check, "probe": probe,
                             "page": urlsplit(uri).path, "param": param, "url": uri,
                             "method": inst.get("method", ""), "zap_alert": alert.get("alert", ""),
                             "zap_seconds": seconds})
    df = pd.DataFrame(rows, columns=["app", "level", "check", "probe", "page", "param", "url",
                                     "method", "zap_alert", "zap_seconds"])
    return label_findings(df, keys)


def finding_key(row):
    """One finding = page + parameter + type for XSS/SQLi, one header or cookie flag otherwise."""
    if row["check"] in ("xss", "sqli"):
        return (row["app"], row["level"], row["check"], normalise_page(row["page"]), row["param"])
    if row["check"] == "header":
        return (row["app"], row["level"], row["probe"])
    return (row["app"], row["level"], row["probe"], row["param"])


def tool_metrics(tool, reported, keys, targets, seconds):
    """Precision of what a tool reports, and how much of the answer key it found."""
    reported = reported.copy()
    reported["key"] = reported.apply(finding_key, axis=1)
    unique = reported.drop_duplicates("key")
    labelled = unique[unique["label"].notna()]
    injection = labelled[labelled["check"].isin(["xss", "sqli"])]
    known = set()
    for app, level in targets:
        if app in keys:
            known |= {(app, level, t, p, prm) for p, prm, t in keys[app].known_vulnerabilities(level)}
    found = {k for k, lab in zip(injection["key"], injection["label"]) if lab == 1}
    precision = labelled["label"].mean() if len(labelled) else float("nan")
    recall = len(found & known) / len(known) if known else float("nan")
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "tool": tool, "findings_reported": len(unique), "unlabelled": int(unique["label"].isna().sum()),
        "precision": precision,
        "precision_xss_sqli": injection["label"].mean() if len(injection) else float("nan"),
        "recall_answer_key": recall, "f1": f1, "scan_seconds": seconds,
    }


def compare_with_zap(zap_findings, predictions, scan_stats, keys, methods=("strict_rule", "random_forest")):
    """Score ZAP and the prototype on the same (application, level) pairs."""
    targets = sorted(set(zip(zap_findings["app"], zap_findings["level"])))
    in_targets = lambda df: df[[t in targets for t in zip(df["app"], df["level"])]]
    stats = in_targets(scan_stats)
    proto_seconds = stats.groupby(["app", "level"])["seconds"].mean().sum() if len(stats) else np.nan
    zap_seconds = zap_findings.groupby(["app", "level"])["zap_seconds"].first().sum(min_count=1)
    rows = [tool_metrics("OWASP ZAP", zap_findings, keys, targets, zap_seconds)]
    preds = in_targets(predictions)
    for method in methods:
        if method not in preds:
            continue
        kept = preds[predicted(method, preds[method]) == 1]
        rows.append(tool_metrics(f"Prototype ({method})", kept, keys, targets, proto_seconds))
    return pd.DataFrame(rows)
