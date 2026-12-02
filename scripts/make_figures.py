"""Draw the report figures from the results files.

    python scripts/make_figures.py   -> figures/*.png
"""

import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import pandas as pd  # noqa: E402
from matplotlib.patches import FancyBboxPatch  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "figures"
INK, MUTED, BOX, ACCENT = "#1d2330", "#5b6475", "#eef1f6", "#2f5fb3"
plt.rcParams.update({"font.family": "Arial", "font.size": 10, "axes.edgecolor": MUTED})


def architecture():
    fig, ax = plt.subplots(figsize=(9, 4.6))
    ax.set_xlim(0, 99)
    ax.set_ylim(5, 52)
    ax.axis("off")

    def box(x, y, w, h, title, sub="", fill=BOX, edge=MUTED):
        ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.4,rounding_size=1.2",
                                    fc=fill, ec=edge, lw=1))
        ax.text(x + w / 2, y + h / 2 + (1.6 if sub else 0), title, ha="center", va="center",
                fontsize=9.5, fontweight="bold", color=INK)
        if sub:
            ax.text(x + w / 2, y + h / 2 - 2.2, sub, ha="center", va="center", fontsize=7.8, color=MUTED)

    def arrow(x1, y1, x2, y2, label=""):
        ax.annotate("", xy=(x2, y2), xytext=(x1, y1),
                    arrowprops=dict(arrowstyle="-|>", color=MUTED, lw=1))
        if label:
            ax.text((x1 + x2) / 2, (y1 + y2) / 2 + 1.4, label, ha="center", fontsize=7.5, color=MUTED)

    X = [1, 26, 51, 76]
    W, H = 21, 10
    lab, sea, ref = ("#fff4e0", "#c98a1b"), ("#e9f3ec", "#3c8a57"), ("#e8eefa", ACCENT)
    box(X[0], 40, W, H, "Test lab (Docker)", "DVWA, Juice Shop, WebGoat", *lab)
    box(X[1], 40, W, H, "Safety guard + client", "local only, one host, cap")
    box(X[2], 40, W, H, "Crawler", "links, forms, fresh tokens")
    box(X[3], 40, W, H, "Checks", "XSS, SQLi, headers, cookies")
    box(X[3], 24, W, H, "Candidate findings", "data/findings.csv")
    box(X[2], 24, W, H, "Labelling", "answer keys (YAML)")
    box(X[1], 24, W, H, "Features", "scanner-visible only")
    box(X[0], 24, W, H, "Models", "LogReg, Random Forest")
    box(X[0], 8, W, H, "Report page", "risk-ranked, fix advice", *ref)
    box(X[1], 8, W, H, "Evaluation", "5 methods, 2 validations")
    box(X[2], 8, W, H, "ZAP importer", "same answer key", *sea)
    box(X[3], 8, W, H, "OWASP ZAP", "same pages and session", *sea)
    for a, b in [(0, 1), (1, 2), (2, 3)]:
        arrow(X[a] + W + 0.6, 45, X[b] - 0.6, 45)
    arrow(X[3] + W / 2, 39.4, X[3] + W / 2, 34.6)
    for a, b in [(3, 2), (2, 1), (1, 0)]:
        arrow(X[a] - 0.6, 29, X[b] + W + 0.6, 29)
    arrow(X[0] + W / 2, 23.4, X[0] + W / 2, 18.6, "")
    arrow(X[0] + W + 0.6, 24.5, X[1] + 3, 18.6)
    arrow(X[3] - 0.6, 13, X[2] + W + 0.6, 13)
    arrow(X[2] - 0.6, 13, X[1] + W + 0.6, 13)
    arrow(X[2] + W / 2, 23.4, X[2] + W / 2, 18.6)
    fig.savefig(OUT / "figure_4_1_architecture.png", dpi=200, bbox_inches="tight", facecolor="white")
    plt.close(fig)


def method_chart():
    m = pd.read_csv(ROOT / "results" / "metrics_app_level.csv")
    s = pd.read_csv(ROOT / "results" / "metrics_stratified.csv")
    names = {"report_all": "Report all", "strict_rule": "Strict rule", "fixed_severity": "Fixed severity",
             "logistic_regression": "Logistic Reg.", "random_forest": "Random Forest"}
    pooled = lambda df: df[df["held_out"] == "all"].set_index("method").loc[list(names)]
    a, b = pooled(m), pooled(s)
    fig, ax = plt.subplots(figsize=(8, 3.4))
    x = range(len(names))
    w = 0.38
    ax.bar([i - w / 2 for i in x], a["f1"], w, color=ACCENT, label="Leave-one-application-out")
    ax.bar([i + w / 2 for i in x], b["f1"], w, color="#9db6e3", label="Stratified 5-fold")
    for i, (va, vb) in enumerate(zip(a["f1"], b["f1"])):
        ax.text(i - w / 2, va + 0.015, f"{va:.2f}", ha="center", fontsize=8, color=INK)
        ax.text(i + w / 2, vb + 0.015, f"{vb:.2f}", ha="center", fontsize=8, color=INK)
    ax.set_xticks(list(x), list(names.values()))
    ax.set_ylim(0, 1.08)
    ax.set_ylabel("F1-score")
    ax.spines[["top", "right"]].set_visible(False)
    ax.legend(frameon=False, loc="upper left", fontsize=8.5)
    fig.savefig(OUT / "figure_6_1_f1_by_method.png", dpi=200, bbox_inches="tight", facecolor="white")
    plt.close(fig)


if __name__ == "__main__":
    OUT.mkdir(exist_ok=True)
    architecture()
    if (ROOT / "results" / "metrics_app_level.csv").exists() and "--no-results" not in sys.argv:
        method_chart()
    print("Figures written to", OUT)
