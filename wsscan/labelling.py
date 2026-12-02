"""Label candidate findings with the answer key."""

import pandas as pd

DIRECT_CHECKS = ("header", "cookie")


def label_findings(findings: pd.DataFrame, keys) -> pd.DataFrame:
    """Add `label` (1 real, 0 false, empty = unlabelled) and `label_source`.

    XSS and SQL injection candidates are looked up in the key. Header and cookie
    findings can be confirmed directly from the response, so they are real.
    Candidates on pages that are not in the key are left for manual checking.
    """
    df = findings.copy()
    labels, sources = [], []
    for row in df.itertuples():
        if row.check in DIRECT_CHECKS:
            labels.append(1)
            sources.append("direct")
            continue
        key = keys.get(row.app)
        value = key.label(row.level, row.page, row.param, row.check) if key else None
        labels.append(value)
        sources.append("key" if value is not None else "unlabelled")
    df["label"] = pd.array(labels, dtype="Int64")
    df["label_source"] = sources
    return df
