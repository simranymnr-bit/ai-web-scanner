"""Turn candidate findings into model features.

Only what the scanner can see is used. The application name, security level,
URL, page and parameter name are left out so that the model cannot memorise
where a finding came from.
"""

import pandas as pd

from wsscan.checks import SEVERITY, sqli, xss

EXCLUDED = ["app", "level", "url", "page", "param", "scan_id", "detail", "label", "label_source"]

NUMERIC = [
    "reflected", "raw_special", "encoded_special", "reflection_count", "content_is_html",
    "status", "status_changed", "status_5xx", "len_change_ratio", "time_delta",
    "new_db_error", "strict", "severity",
]

CATEGORIES = {
    "check": ["xss", "sqli", "header", "cookie"],
    "location": ["query", "form", "header", "cookie"],
    "probe": [f"xss:{p}" for p in xss.PROBES] + [f"sqli:{p}" for p in sqli.PROBES]
             + [k for k in SEVERITY if ":" in k],
    "context": ["none", "html", "attribute", "script", "comment"],
    "db_error_family": ["none"] + list(sqli.ERROR_PATTERNS),
}


def build_features(df: pd.DataFrame) -> pd.DataFrame:
    parts = [df[NUMERIC].astype(float).fillna(0.0)]
    for column, categories in CATEGORIES.items():
        values = df[column].where(df[column].isin(categories), "other")
        values = pd.Categorical(values, categories=categories + ["other"])
        parts.append(pd.get_dummies(values, prefix=column, dtype=float).set_index(df.index))
    return pd.concat(parts, axis=1)
