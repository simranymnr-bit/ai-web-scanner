from pathlib import Path

import numpy as np
import pandas as pd

from wsscan import evaluation
from wsscan.checks import empty_finding
from wsscan.features import EXCLUDED, build_features
from wsscan.keys import load_keys
from wsscan.labelling import label_findings

KEYS = load_keys(Path(__file__).resolve().parent.parent / "answer_keys")


def _row(level, page, param, check, **kw):
    return {**empty_finding(check=check, page=page, param=param,
                            probe=kw.pop("probe", f"{check}:plain" if check == "xss" else "sqli:single_quote"), **kw),
            "app": "testapp", "level": level, "scan_id": "t"}


def test_labelling_uses_key_levels_and_leaves_unknown_pages():
    df = pd.DataFrame([
        _row("low", "/search", "q", "xss"),
        _row("impossible", "/search", "q", "xss"),
        _row("low", "/search", "other", "xss"),
        _row("low", "/not-in-key", "q", "xss"),
        _row("low", "/", "sid", "cookie", probe="cookie:httponly"),
    ])
    out = label_findings(df, KEYS)
    assert out["label"].tolist()[:3] == [1, 0, 0]
    assert pd.isna(out["label"].iloc[3]) and out["label_source"].iloc[3] == "unlabelled"
    assert out["label"].iloc[4] == 1 and out["label_source"].iloc[4] == "direct"


def test_features_leave_out_where_a_finding_came_from():
    df = pd.DataFrame([_row("low", "/search", "q", "xss"), _row("medium", "/item", "id", "sqli")])
    X = build_features(df)
    for column in EXCLUDED:
        assert not any(c == column or c.startswith(column + "_") for c in X.columns)
    assert X.shape[0] == 2 and np.isfinite(X.to_numpy()).all()


def _dataset():
    rng = np.random.default_rng(0)
    rows = []
    for level in ("low", "medium", "impossible"):
        for i in range(20):
            real = level != "impossible" and i % 2 == 0
            rows.append(_row(level, "/search" if i % 3 else "/item", "q" if i % 3 else "id",
                             "xss" if i % 3 else "sqli", raw_special=int(real),
                             strict=int(real), len_change_ratio=float(rng.random())))
    df = label_findings(pd.DataFrame(rows), KEYS)
    df["label"] = df["raw_special"].astype("Int64")  # simple, learnable labels for the test
    return df


def test_group_validation_holds_out_each_level():
    df = _dataset()
    y = df["label"].astype(int).to_numpy()
    column, groups, splits = evaluation.make_splits(df, y, "group")
    assert column == "level" and len(splits) == 3
    for train, test in splits:
        assert len(set(groups[test])) == 1 and set(groups[test]).isdisjoint(groups[train])


def test_each_validation_type_saves_its_own_files(tmp_path):
    df = _dataset()
    targets = [("testapp", l) for l in ("low", "medium", "impossible")]
    results = evaluation.run_evaluation(df, KEYS, targets, tmp_path)
    assert set(results) == {"group", "stratified"}
    for metrics_file, predictions_file in evaluation.OUTPUT_FILES.values():
        assert (tmp_path / metrics_file).exists() and (tmp_path / predictions_file).exists()
    group = pd.read_csv(tmp_path / "metrics_app_level.csv")
    strat = pd.read_csv(tmp_path / "metrics_stratified.csv")
    assert set(group["validation"]) == {"group"} and set(strat["validation"]) == {"stratified"}
    assert set(group["method"]) == set(evaluation.METHODS)
