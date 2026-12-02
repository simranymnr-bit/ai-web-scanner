"""Compare the five methods on findings the models have not seen.

Two validation types are run and each saves its own files, so the second can
never overwrite the first:

* group  -> metrics_app_level.csv / predictions_app_level.csv
  Holds out one whole application at a time, or one security level when only
  one application is in the data.
* stratified -> metrics_stratified.csv / predictions_stratified.csv
  Stratified five-fold. More optimistic, because findings from the same page
  can appear in both the training and the test part.
"""

import logging
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score
from sklearn.model_selection import LeaveOneGroupOut, StratifiedKFold

from wsscan.features import build_features
from wsscan.keys import normalise_page
from wsscan.models import MODEL_NAMES, SEED, fit_predict

log = logging.getLogger(__name__)

METHODS = ["report_all", "strict_rule", "fixed_severity"] + MODEL_NAMES
SEVERITY_THRESHOLD = 0.5   # fixed-severity ranking reports medium severity and above
PROBABILITY_THRESHOLD = 0.5
OUTPUT_FILES = {
    "group": ("metrics_app_level.csv", "predictions_app_level.csv"),
    "stratified": ("metrics_stratified.csv", "predictions_stratified.csv"),
}


def predicted(method, score):
    score = np.asarray(score, dtype=float)
    if method == "report_all":
        return np.ones_like(score, dtype=int)
    if method == "strict_rule":
        return (score >= 1).astype(int)
    if method == "fixed_severity":
        return (score >= SEVERITY_THRESHOLD).astype(int)
    return (score >= PROBABILITY_THRESHOLD).astype(int)


def precision_at_k(y, score, k=10):
    order = np.argsort(-np.asarray(score, dtype=float), kind="mergesort")[:k]
    return float(np.mean(np.asarray(y)[order])) if len(order) else float("nan")


def finding_id(row):
    return (row.app, row.level, normalise_page(row.page), row.param, row.check)


def key_coverage(rows, pred, keys, targets):
    """Share of known vulnerabilities in the answer key that were reported as real."""
    known = set()
    for app, level in targets:
        if app in keys:
            known |= {(app, level) + k for k in keys[app].known_vulnerabilities(level)}
    if not known:
        return float("nan")
    found = {finding_id(r) for r, p in zip(rows.itertuples(), pred)
             if p and r.check in ("xss", "sqli")}
    return len(found & known) / len(known)


def compute_metrics(y, score, pred):
    y, pred = np.asarray(y, dtype=int), np.asarray(pred, dtype=int)
    tp = int(((pred == 1) & (y == 1)).sum())
    fp = int(((pred == 1) & (y == 0)).sum())
    fn = int(((pred == 0) & (y == 1)).sum())
    tn = int(((pred == 0) & (y == 0)).sum())
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "n": len(y), "n_real": int(y.sum()), "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "precision": precision, "recall": recall, "f1": f1,
        "false_positive_rate": fp / (fp + tn) if fp + tn else 0.0,
        "average_precision": average_precision_score(y, score) if 0 < y.sum() < len(y) else float("nan"),
        "precision_at_10": precision_at_k(y, score),
    }


def method_scores(df, X, y, splits):
    """Out-of-fold scores: every finding is scored by models that never saw it."""
    out = pd.DataFrame(index=df.index)
    out["fold"] = -1
    for name in MODEL_NAMES:
        out[name] = np.nan
    for fold, (train, test) in enumerate(splits):
        out.iloc[test, out.columns.get_loc("fold")] = fold
        if len(np.unique(y[train])) < 2:
            log.warning("Fold %d: training part has only one class", fold)
        for name in MODEL_NAMES:
            out.iloc[test, out.columns.get_loc(name)] = fit_predict(name, X.iloc[train], y[train], X.iloc[test])
    out["report_all"] = 1.0
    out["strict_rule"] = df["strict"].astype(float)
    out["fixed_severity"] = df["severity"].astype(float)
    return out


def make_splits(df, y, validation):
    if validation == "group":
        column = "app" if df["app"].nunique() > 1 else "level"
        groups = df[column].astype(str).to_numpy()
        if len(np.unique(groups)) < 2:
            raise ValueError("Group validation needs at least two applications or two security levels")
        return column, groups, list(LeaveOneGroupOut().split(df, y, groups))
    minority = int(min(y.sum(), len(y) - y.sum()))
    n_splits = min(5, minority)
    if n_splits < 2:
        raise ValueError("Stratified validation needs at least two findings of each class")
    if n_splits < 5:
        log.warning("Only %d findings in the smaller class: using %d folds", minority, n_splits)
    skf = StratifiedKFold(n_splits=n_splits, shuffle=True, random_state=SEED)
    return "random_fold", None, list(skf.split(df, y))


def evaluate(labelled, keys, targets, validation):
    df = labelled[labelled["label"].notna()].reset_index(drop=True)
    y = df["label"].astype(int).to_numpy()
    X = build_features(df)
    held_out_by, groups, splits = make_splits(df, y, validation)
    scores = method_scores(df, X, y, splits)

    rows = []
    parts = [("all", np.arange(len(df)), targets)]
    if groups is not None:
        for group in sorted(np.unique(groups)):
            idx = np.where(groups == group)[0]
            parts.append((group, idx, [t for t in targets if str(t[0 if held_out_by == "app" else 1]) == group]))
    for part, idx, part_targets in parts:
        for method in METHODS:
            score = scores[method].to_numpy()[idx]
            pred = predicted(method, score)
            m = compute_metrics(y[idx], score, pred)
            m["key_coverage"] = key_coverage(df.iloc[idx], pred, keys, part_targets)
            rows.append({"validation": validation, "held_out_by": held_out_by,
                         "held_out": part, "method": method, **m})
    metrics = pd.DataFrame(rows)
    keep = ["scan_id", "app", "level", "check", "page", "param", "probe", "severity", "label"]
    predictions = pd.concat([df[keep], scores], axis=1)
    return metrics, predictions


def run_evaluation(labelled, keys, targets, results_dir):
    results_dir = Path(results_dir)
    results_dir.mkdir(parents=True, exist_ok=True)
    out = {}
    for validation, (metrics_file, predictions_file) in OUTPUT_FILES.items():
        try:
            metrics, predictions = evaluate(labelled, keys, targets, validation)
        except ValueError as exc:
            log.warning("Skipping %s validation: %s", validation, exc)
            continue
        metrics.to_csv(results_dir / metrics_file, index=False)
        predictions.to_csv(results_dir / predictions_file, index=False)
        out[validation] = metrics
    return out


def choose_model(metrics):
    """The model with the higher pooled F1-score in the group validation."""
    pooled = metrics[(metrics["held_out"] == "all") & metrics["method"].isin(MODEL_NAMES)]
    return pooled.sort_values(["f1", "average_precision"], ascending=False)["method"].iloc[0]
