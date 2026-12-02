"""Command line interface.

    wsscan scan      --config config/lab.yaml     scan targets  -> data/findings.csv, results/scan_stats.csv
    wsscan label     --config config/lab.yaml     answer key    -> data/labelled.csv, data/unlabelled_for_review.csv
    wsscan evaluate  --config config/lab.yaml     validation    -> results/metrics_*.csv, results/predictions_*.csv
    wsscan train     --config config/lab.yaml     final model   -> results/scored_findings.csv
    wsscan zap-import report.json --app dvwa --level low --seconds 41.2 --config config/lab.yaml
    wsscan compare   --config config/lab.yaml     ZAP vs prototype -> results/zap_metrics.csv
    wsscan report    --config config/lab.yaml     report page on http://127.0.0.1:5000
    wsscan pipeline  --config config/lab.yaml     scan, label, evaluate, train and (if ZAP files exist) compare
"""

import argparse
import logging
import sys
from pathlib import Path

import pandas as pd
import yaml

from wsscan import evaluation, scanner, scoring, zap
from wsscan.keys import load_keys
from wsscan.labelling import label_findings

log = logging.getLogger("wsscan")


class Paths:
    def __init__(self, cfg, config_path):
        root = Path(config_path).resolve().parent.parent
        self.data = root / cfg.get("data_dir", "data")
        self.results = root / cfg.get("results_dir", "results")
        self.keys = root / cfg.get("answer_keys", "answer_keys")
        self.data.mkdir(parents=True, exist_ok=True)
        self.results.mkdir(parents=True, exist_ok=True)
        self.findings = self.data / "findings.csv"
        self.labelled = self.data / "labelled.csv"
        self.review = self.data / "unlabelled_for_review.csv"
        self.stats = self.results / "scan_stats.csv"


def read_csv(path):
    return pd.read_csv(path, keep_default_na=False, na_values=[""], dtype={"level": str})


def scanned_targets(paths):
    stats = read_csv(paths.stats)
    return sorted(set(zip(stats["app"], stats["level"])))


def cmd_scan(cfg, paths, args):
    rows, stats = [], []
    for target in cfg["targets"]:
        if args.only and target["app"] != args.only:
            continue
        findings, target_stats = scanner.scan(target, runs=args.runs or cfg.get("runs", 1))
        rows += findings
        stats += target_stats
    if not stats:
        sys.exit("No targets matched")
    new = pd.DataFrame(rows)
    new_stats = pd.DataFrame(stats)
    if args.only and paths.findings.exists():  # keep the results for the other applications
        new = pd.concat([read_csv(paths.findings).query("app != @args.only"), new])
        new_stats = pd.concat([read_csv(paths.stats).query("app != @args.only"), new_stats])
    new.to_csv(paths.findings, index=False)
    new_stats.to_csv(paths.stats, index=False)
    log.info("Saved %d candidate findings to %s", len(new), paths.findings)


def cmd_label(cfg, paths, args):
    labelled = label_findings(read_csv(paths.findings), load_keys(paths.keys))
    labelled.to_csv(paths.labelled, index=False)
    review = labelled[labelled["label"].isna()]
    review.to_csv(paths.review, index=False)
    counts = labelled["label_source"].value_counts().to_dict()
    log.info("Labelled %d findings %s; %d true, %d false; %d left for manual review in %s",
             len(labelled), counts, int((labelled["label"] == 1).sum()),
             int((labelled["label"] == 0).sum()), len(review), paths.review)


def cmd_evaluate(cfg, paths, args):
    results = evaluation.run_evaluation(read_csv(paths.labelled), load_keys(paths.keys),
                                        scanned_targets(paths), paths.results)
    for validation, metrics in results.items():
        pooled = metrics[metrics["held_out"] == "all"]
        cols = ["method", "precision", "recall", "f1", "false_positive_rate", "key_coverage"]
        log.info("%s validation (pooled):\n%s", validation, pooled[cols].round(3).to_string(index=False))


def cmd_train(cfg, paths, args):
    model = args.model
    if not model:
        metrics_file = paths.results / evaluation.OUTPUT_FILES["group"][0]
        model = evaluation.choose_model(read_csv(metrics_file)) if metrics_file.exists() else "random_forest"
    scored = scoring.train_and_score(read_csv(paths.labelled), model, paths.results)
    log.info("Trained %s on all labelled findings and scored %d findings", model, len(scored))


def cmd_zap_import(cfg, paths, args):
    df = zap.import_zap_json(args.report, args.app, args.level, load_keys(paths.keys), args.seconds)
    out = paths.data / f"zap_findings_{args.app}_{args.level}.csv"
    df.to_csv(out, index=False)
    log.info("Imported %d ZAP alerts to %s", len(df), out)


def cmd_compare(cfg, paths, args):
    files = sorted(paths.data.glob("zap_findings_*.csv"))
    if not files:
        log.info("No ZAP findings in %s; run 'wsscan zap-import' first", paths.data)
        return
    keys = load_keys(paths.keys)
    # Label again with the current answer keys, which may have grown since the import.
    zap_findings = label_findings(pd.concat([read_csv(f) for f in files]).drop(columns=["label", "label_source"]), keys)
    predictions = read_csv(paths.results / evaluation.OUTPUT_FILES["group"][1])
    table = zap.compare_with_zap(zap_findings, predictions, read_csv(paths.stats), keys)
    table.to_csv(paths.results / "zap_metrics.csv", index=False)
    log.info("Comparison with ZAP:\n%s", table.round(3).to_string(index=False))


def cmd_report(cfg, paths, args):
    from wsscan.report_app import create_app
    create_app(paths.results / "scored_findings.csv").run(host="127.0.0.1", port=args.port)


def cmd_pipeline(cfg, paths, args):
    if not args.skip_scan:
        cmd_scan(cfg, paths, args)
    cmd_label(cfg, paths, args)
    cmd_evaluate(cfg, paths, args)
    cmd_train(cfg, paths, args)
    cmd_compare(cfg, paths, args)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="wsscan", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)

    def add(name, func, **kw):
        p = sub.add_parser(name, **kw)
        p.add_argument("--config", default="config/lab.yaml")
        p.set_defaults(func=func)
        return p

    for name, func in [("scan", cmd_scan), ("pipeline", cmd_pipeline)]:
        p = add(name, func)
        p.add_argument("--only", help="scan only this application")
        p.add_argument("--runs", type=int, help="repeat each scan to average the scan time")
        if name == "pipeline":
            p.add_argument("--skip-scan", action="store_true", help="reuse data/findings.csv")
            p.add_argument("--model", choices=["logistic_regression", "random_forest"])
    add("label", cmd_label)
    add("evaluate", cmd_evaluate)
    add("train", cmd_train).add_argument("--model", choices=["logistic_regression", "random_forest"])
    p = add("zap-import", cmd_zap_import)
    p.add_argument("report", help="ZAP report in Traditional JSON format")
    p.add_argument("--app", required=True)
    p.add_argument("--level", default="default")
    p.add_argument("--seconds", type=float, help="how long the ZAP scan took")
    add("compare", cmd_compare)
    add("report", cmd_report).add_argument("--port", type=int, default=5000)

    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    cfg = yaml.safe_load(Path(args.config).read_text())
    args.func(cfg, Paths(cfg, args.config), args)


if __name__ == "__main__":
    main()
