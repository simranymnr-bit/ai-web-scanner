"""Train the chosen model on all labelled findings and score every finding."""

from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from wsscan.advice import advice_for
from wsscan.features import build_features
from wsscan.models import make_model, risk_level, risk_score


def train_and_score(labelled, model_name, results_dir):
    train = labelled[labelled["label"].notna()]
    X_train = build_features(train)
    y_train = train["label"].astype(int).to_numpy()
    model = make_model(model_name).fit(X_train, y_train)
    joblib.dump({"name": model_name, "model": model, "columns": list(X_train.columns)},
                Path(results_dir) / f"model_{model_name}.joblib")

    scored = labelled.copy()
    scored["probability"] = model.predict_proba(build_features(scored))[:, 1]
    scored["risk_score"] = risk_score(scored["severity"], scored["probability"])
    scored["risk_level"] = [risk_level(s) for s in scored["risk_score"]]
    scored["model"] = model_name
    scored["advice"] = [advice_for(c, p) for c, p in zip(scored["check"], scored["probe"])]
    scored.to_csv(Path(results_dir) / "scored_findings.csv", index=False)
    return scored


def report_rows(scored: pd.DataFrame) -> pd.DataFrame:
    """One row per finding (page + parameter + type), highest risk first."""
    key = np.where(scored["check"].isin(["xss", "sqli"]),
                   scored["page"].astype(str) + "|" + scored["param"].astype(str) + "|" + scored["check"],
                   scored["probe"].astype(str) + "|" + scored["param"].astype(str))
    df = scored.assign(_key=scored["app"] + "|" + scored["level"].astype(str) + "|" + key)
    df = df.sort_values("risk_score", ascending=False).drop_duplicates("_key")
    return df.drop(columns="_key")
