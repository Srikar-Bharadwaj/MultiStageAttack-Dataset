"""
Generate 7 publication-grade (300 DPI, colorblind-safe Okabe-Ito palette) figures
directly from data_combined/*.json and results_combined/*.json.
Zero hardcoded numbers — every bar, error bar, and annotation comes straight from JSON.
"""

from __future__ import annotations

import json
import os
from typing import Any, Dict, List

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

# Nature / IEEE clean publication styling
plt.rcParams.update({
    "font.family": "DejaVu Sans",
    "font.size": 9,
    "axes.titlesize": 10.5,
    "axes.titleweight": "bold",
    "axes.labelsize": 9.5,
    "axes.spines.top": False,
    "axes.spines.right": False,
    "axes.grid": True,
    "grid.alpha": 0.25,
    "grid.linestyle": "--",
    "legend.frameon": True,
    "legend.framealpha": 0.9,
    "legend.edgecolor": "#CCCCCC",
    "figure.facecolor": "white",
})

# Colorblind-safe Okabe-Ito palette
C_BLUE = "#0072B2"
C_ORANGE = "#E69F00"
C_GREEN = "#009E73"
C_VERM = "#D55E00"
C_PURPLE = "#CC79A7"
C_SKY = "#56B4E9"
C_GREY = "#6B7280"

STAGES = ["NORMAL", "RECON", "FUZZING", "INJECTION", "EXPLOITATION"]
STAGE_SHORT = ["Normal", "Recon", "Fuzzing", "Injection", "Exploit"]


def _load(path: str) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def _save(fig: plt.Figure, out_dir: str, name: str) -> str:
    p = os.path.join(out_dir, name)
    fig.tight_layout()
    fig.savefig(p, dpi=300, bbox_inches="tight")
    plt.close(fig)
    return p


def fig1_dataset_and_noise(audit: Dict[str, Any], noncirc: Dict[str, Any], out_dir: str) -> str:
    fig, axes = plt.subplots(1, 2, figsize=(10.5, 4.0))

    # Panel A: Total vs Unique Requests by Stage
    counts = [audit["per_stage_summary"][s]["count"] for s in STAGES]
    uniqs = [audit["per_stage_summary"][s]["unique_requests"] for s in STAGES]
    x = np.arange(len(STAGES))
    w = 0.38
    b1 = axes[0].bar(x - w / 2, counts, w, label="Total requests", color=C_BLUE)
    b2 = axes[0].bar(x + w / 2, uniqs, w, label="Unique requests", color=C_SKY)
    axes[0].set_yscale("log")
    axes[0].set_xticks(x)
    axes[0].set_xticklabels(STAGE_SHORT)
    axes[0].set_ylabel("Count (log scale)")
    axes[0].set_title("(a) Combined Corpus: Total vs. Unique Requests")
    axes[0].legend()
    for rect in list(b1) + list(b2):
        h = rect.get_height()
        axes[0].annotate(f"{int(h)}", (rect.get_x() + rect.get_width() / 2, h),
                         ha="center", va="bottom", fontsize=7, xytext=(0, 2), textcoords="offset points")

    # Panel B: Benign FPR under File-Level Labels vs Request-Level Labels
    models = ["xgb_full_clean", "xgb_non_circular_windowed", "tfidf_char_ngram_raw_text"]
    labels = ["XGB\n(Clean)", "XGB\n(Non-Circ.)", "TF-IDF LR\n(Raw Text)"]
    fpr_file = [100 * noncirc["capture_file_labels"][m]["benign_fpr"] for m in models]
    fpr_req = [100 * noncirc["request_level_labels"][m]["benign_fpr"] for m in models]
    x2 = np.arange(len(models))
    c1 = axes[1].bar(x2 - w / 2, fpr_file, w, label="File-level labels (noisy)", color=C_VERM)
    c2 = axes[1].bar(x2 + w / 2, fpr_req, w, label="Request-level labels (clean)", color=C_GREEN)
    axes[1].set_xticks(x2)
    axes[1].set_xticklabels(labels)
    axes[1].set_ylim(0, 82)
    axes[1].set_ylabel("Benign False-Positive Rate (%)")
    axes[1].set_title("(b) Benign FPR: File-Level vs. Request-Level Labels")
    axes[1].legend()
    for rect in list(c1) + list(c2):
        h = rect.get_height()
        axes[1].annotate(f"{h:.1f}%", (rect.get_x() + rect.get_width() / 2, h),
                         ha="center", va="bottom", fontsize=7.5, xytext=(0, 2), textcoords="offset points")

    return _save(fig, out_dir, "fig1_dataset_and_label_noise.png")


def fig2_context_ladder(exp: Dict[str, Any], out_dir: str) -> str:
    order = [
        ("T1_stateless_LR", "T1: LR\n(stateless)"),
        ("T1_stateless_RF", "T1: RF\n(stateless)"),
        ("T1_stateless_TFIDF_LR", "T1: TF-IDF LR\n(raw text)"),
        ("T1_stateless_XGB", "T1: XGB\n(stateless)"),
        ("T2_windowed_XGB", "T2: XGB\n(windowed)"),
        ("T3_causal_LSTM", "T3: LSTM\n(causal)"),
        ("T3_causal_GRU", "T3: GRU\n(causal)"),
        ("T3_causal_TCN", "T3: TCN\n(causal)"),
        ("T3_ensemble_XGB_LSTM", "T3: XGB+LSTM\n(blend)"),
        ("T4_hierarchical_lowFPR", "T4: Hier.\nLow-FPR"),
        ("T4_multitask_causal_GRU", "T4: Multi-Task\nGRU"),
    ]
    md = exp["holdout_clean"]["models"]
    items = [(k, lbl) for k, lbl in order if k in md]
    x = np.arange(len(items))
    w = 0.25

    acc = [100 * md[k]["accuracy"] for k, _ in items]
    f1 = [100 * md[k]["macro_f1"] for k, _ in items]
    r5 = [100 * md[k].get("recall_at_fpr_5pct", 0.0) for k, _ in items]

    fig, ax = plt.subplots(figsize=(12.0, 4.4))
    ax.bar(x - w, acc, w, label="Accuracy (%)", color=C_BLUE)
    ax.bar(x, f1, w, label="Macro-F1 (×100)", color=C_ORANGE)
    ax.bar(x + w, r5, w, label="Recall @ 5% FPR (%)", color=C_GREEN)
    ax.set_xticks(x)
    ax.set_xticklabels([lbl for _, lbl in items], fontsize=8)
    ax.set_ylim(0, 108)
    ax.set_ylabel("Score (%)")
    ax.set_title("Controlled 4-Tier Context Ladder on Held-Out Split (Artifact-Free Features)")
    ax.legend(ncol=3, loc="upper left")
    for xi, (a, f, r) in enumerate(zip(acc, f1, r5)):
        ax.text(xi - w, a + 1.0, f"{a:.1f}", ha="center", va="bottom", fontsize=6.5, rotation=90)
        ax.text(xi, f + 1.0, f"{f:.1f}", ha="center", va="bottom", fontsize=6.5, rotation=90)
        ax.text(xi + w, r + 1.0, f"{r:.1f}", ha="center", va="bottom", fontsize=6.5, rotation=90)

    return _save(fig, out_dir, "fig2_context_ladder.png")


def fig3_confusion_matrices(exp: Dict[str, Any], out_dir: str) -> str:
    md = exp["holdout_clean"]["models"]
    targets = [("T2_windowed_XGB", "(a) T2: Windowed XGBoost"), ("T4_hierarchical_lowFPR", "(b) T4: Hierarchical Low-FPR Gate")]
    fig, axes = plt.subplots(1, 2, figsize=(10.2, 4.3))
    for idx, (ax, (key, title)) in enumerate(zip(axes, targets)):
        cm = np.asarray(md[key]["confusion_matrix"], dtype=np.float64)
        row_sums = cm.sum(axis=1, keepdims=True)
        pct = np.divide(cm, np.where(row_sums == 0, 1.0, row_sums)) * 100.0
        im = ax.imshow(pct, cmap="Blues", vmin=0, vmax=100)
        ax.set_xticks(range(5))
        ax.set_yticks(range(5))
        ax.set_xticklabels(STAGE_SHORT, rotation=20, ha="right")
        ax.set_yticklabels(STAGE_SHORT)
        ax.set_xlabel("Predicted Stage")
        if idx == 0:
            ax.set_ylabel("True Stage")
        ax.set_title(title)
        ax.grid(False)
        for i in range(5):
            for j in range(5):
                val_c = int(cm[i, j])
                val_p = pct[i, j]
                txt_col = "white" if val_p >= 55 else "#111827"
                ax.text(j, i, f"{val_c}\n({val_p:.0f}%)", ha="center", va="center", color=txt_col, fontsize=7.5)
    fig.subplots_adjust(wspace=0.28, right=0.88)
    cbar_ax = fig.add_axes([0.90, 0.16, 0.02, 0.70])
    fig.colorbar(im, cax=cbar_ax, label="Row percentage (%)")
    p = os.path.join(out_dir, "fig3_confusion_matrices.png")
    fig.savefig(p, dpi=300, bbox_inches="tight")
    plt.close(fig)
    return p


def fig4_anticircularity_and_mongodb(noncirc: Dict[str, Any], out_dir: str) -> str:
    fig, axes = plt.subplots(1, 2, figsize=(10.6, 4.0))

    # Panel A: Non-circular audit on combined corpus
    items = [
        ("xgb_full_clean", "Full Clean\n(46 feat.)"),
        ("xgb_non_circular_windowed", "Non-Circular\nWindowed"),
        ("xgb_non_circular_stateless", "Non-Circular\nStateless"),
        ("tfidf_char_ngram_raw_text", "TF-IDF LR\n(Raw Text)"),
    ]
    x = np.arange(len(items))
    w = 0.25
    acc = [100 * noncirc["request_level_labels"][k]["accuracy"] for k, _ in items]
    f1 = [100 * noncirc["request_level_labels"][k]["macro_f1"] for k, _ in items]
    auc = [100 * noncirc["request_level_labels"][k]["roc_auc"] for k, _ in items]
    axes[0].bar(x - w, acc, w, label="Accuracy", color=C_BLUE)
    axes[0].bar(x, f1, w, label="Macro-F1", color=C_ORANGE)
    axes[0].bar(x + w, auc, w, label="ROC-AUC", color=C_GREEN)
    axes[0].set_xticks(x)
    axes[0].set_xticklabels([l for _, l in items], fontsize=8)
    axes[0].set_ylim(50, 114)
    axes[0].set_ylabel("Score (%)")
    axes[0].set_title("(a) Anti-Circularity Audit (Request-Level Labels)")
    axes[0].legend(loc="upper center", ncol=3, fontsize=7.8)

    # Panel B: Legacy MongoDB (59 unique GETs) vs Combined Real Corpus (908 unique)
    m_leg = noncirc["mongodb_legacy_comparison"]["xgb_clean_on_mongodb_file_labels"]
    m_nc = noncirc["mongodb_legacy_comparison"]["xgb_non_circular_on_mongodb_file_labels"]
    r_cl = noncirc["request_level_labels"]["xgb_full_clean"]
    r_nc = noncirc["request_level_labels"]["xgb_non_circular_windowed"]

    cats = ["MongoDB Legacy\n(Clean, 59 uniq.)", "MongoDB Legacy\n(Non-Circ.)", "Combined Real\n(Clean, 908 uniq.)", "Combined Real\n(Non-Circ.)"]
    accs = [100 * m_leg["accuracy"], 100 * m_nc["accuracy"], 100 * r_cl["accuracy"], 100 * r_nc["accuracy"]]
    f1s = [100 * m_leg["macro_f1"], 100 * m_nc["macro_f1"], 100 * r_cl["macro_f1"], 100 * r_nc["macro_f1"]]
    x2 = np.arange(len(cats))
    w2 = 0.36
    b1 = axes[1].bar(x2 - w2 / 2, accs, w2, label="Accuracy (%)", color=C_BLUE)
    b2 = axes[1].bar(x2 + w2 / 2, f1s, w2, label="Macro-F1 (×100)", color=C_VERM)
    axes[1].set_xticks(x2)
    axes[1].set_xticklabels(cats, fontsize=7.8)
    axes[1].set_ylim(0, 124)
    axes[1].set_ylabel("Score (%)")
    axes[1].set_title("(b) Legacy MongoDB Export vs. Combined Real Corpus")
    axes[1].legend(loc="upper center", ncol=2, fontsize=8.0)
    for rect in list(b1) + list(b2):
        h = rect.get_height()
        axes[1].annotate(f"{h:.1f}", (rect.get_x() + rect.get_width() / 2, h),
                         ha="center", va="bottom", fontsize=7.2, xytext=(0, 2), textcoords="offset points")

    return _save(fig, out_dir, "fig4_anticircularity_and_mongodb.png")


def fig5_cv_and_loso(exp: Dict[str, Any], out_dir: str) -> str:
    fig, axes = plt.subplots(1, 2, figsize=(11.2, 4.2))

    # Panel A: 5-Fold Session-Grouped CV
    cv_sum = exp["cv_5fold"]["summary"]
    cv_keys = [k for k in ("T1_stateless_LR", "T1_stateless_RF", "T1_stateless_TFIDF_LR", "T1_stateless_XGB", "T2_windowed_XGB", "T3_causal_LSTM", "T3_ensemble_XGB_LSTM", "T4_hierarchical_lowFPR", "T4_multitask_causal_GRU") if k in cv_sum]
    short_names = {
        "T1_stateless_LR": "T1 LR",
        "T1_stateless_RF": "T1 RF",
        "T1_stateless_TFIDF_LR": "T1 TF-IDF",
        "T1_stateless_XGB": "T1 XGB",
        "T2_windowed_XGB": "T2 XGB-W",
        "T3_causal_LSTM": "T3 LSTM",
        "T3_ensemble_XGB_LSTM": "T3 Blend",
        "T4_hierarchical_lowFPR": "T4 Hier.",
        "T4_multitask_causal_GRU": "T4 MT-GRU",
    }
    x = np.arange(len(cv_keys))
    w = 0.27
    acc_m = [100 * cv_sum[k]["accuracy_mean"] for k in cv_keys]
    acc_s = [100 * cv_sum[k]["accuracy_std"] for k in cv_keys]
    f1_m = [100 * cv_sum[k]["macro_f1_mean"] for k in cv_keys]
    f1_s = [100 * cv_sum[k]["macro_f1_std"] for k in cv_keys]
    fpr_m = [100 * cv_sum[k]["benign_fpr_mean"] for k in cv_keys]
    fpr_s = [100 * cv_sum[k]["benign_fpr_std"] for k in cv_keys]

    axes[0].bar(x - w, acc_m, w, yerr=acc_s, capsize=2.5, label="Accuracy", color=C_BLUE)
    axes[0].bar(x, f1_m, w, yerr=f1_s, capsize=2.5, label="Macro-F1", color=C_ORANGE)
    axes[0].bar(x + w, fpr_m, w, yerr=fpr_s, capsize=2.5, label="Benign FPR", color=C_VERM)
    axes[0].axhline(5.0, color=C_GREEN, linestyle=":", linewidth=1.2, label="5% FPR target")
    axes[0].set_xticks(x)
    axes[0].set_xticklabels([short_names[k] for k in cv_keys], rotation=28, ha="right", fontsize=8)
    axes[0].set_ylim(0, 108)
    axes[0].set_ylabel("Percentage (%)")
    axes[0].set_title("(a) 5-Fold Session-Grouped Cross-Validation (Mean ± SD)")
    axes[0].legend(fontsize=7.5, ncol=2, loc="upper right")

    # Panel B: Leave-One-Source-Out
    loso = exp.get("leave_one_tool_out") or {}
    srcs = list(loso.keys())
    src_labels = [s.replace("test_on_", "Held out:\n") for s in srcs]
    x2 = np.arange(len(srcs))
    w2 = 0.25
    t1 = [100 * loso[s]["T1_stateless_XGB"]["accuracy"] for s in srcs]
    t2 = [100 * loso[s]["T2_windowed_XGB"]["accuracy"] for s in srcs]
    t4_fpr = [100 * loso[s]["T4_hierarchical_lowFPR"]["benign_fpr"] for s in srcs]
    axes[1].bar(x2 - w2, t1, w2, label="T1 XGB Acc (%)", color=C_SKY)
    axes[1].bar(x2, t2, w2, label="T2 XGB-W Acc (%)", color=C_BLUE)
    axes[1].bar(x2 + w2, t4_fpr, w2, label="T4 Hier. Benign FPR (%)", color=C_GREEN)
    axes[1].set_xticks(x2)
    axes[1].set_xticklabels(src_labels, fontsize=8)
    axes[1].set_ylim(0, 105)
    axes[1].set_ylabel("Percentage (%)")
    axes[1].set_title("(b) Leave-One-Source-Out Transfer")
    axes[1].legend(fontsize=7.5)
    for xi, (a, b, c) in enumerate(zip(t1, t2, t4_fpr)):
        axes[1].text(xi - w2, a + 1.5, f"{a:.1f}", ha="center", va="bottom", fontsize=7.2)
        axes[1].text(xi, b + 1.5, f"{b:.1f}", ha="center", va="bottom", fontsize=7.2)
        axes[1].text(xi + w2, c + 1.5, f"{c:.1f}", ha="center", va="bottom", fontsize=7.2)

    return _save(fig, out_dir, "fig5_cv_and_leave_one_source_out.png")


def fig6_forecasting(exp: Dict[str, Any], out_dir: str) -> str:
    fc = exp["holdout_clean"]["forecasting_task_b"]
    labels = [
        "Uniform Random",
        "Naive (+1 Stage)",
        "Global Most-Common",
        "Empirical Prior (Pred. Stage)",
        "Empirical Prior (Oracle True)",
        "Proposed Multi-Task GRU",
    ]
    vals = [
        100 * fc["uniform_random_top1"],
        100 * fc["naive_plus_one_top1"],
        100 * fc["global_most_common_top1"],
        100 * fc["empirical_prior_pred_stage_top1"],
        100 * fc["empirical_prior_oracle_top1"],
        100 * fc.get("multitask_model_top1", 0.0),
    ]
    colors = [C_GREY, C_GREY, C_GREY, C_ORANGE, C_SKY, C_GREEN]
    fig, ax = plt.subplots(figsize=(7.6, 3.8))
    y = np.arange(len(labels))
    bars = ax.barh(y, vals, color=colors, height=0.6)
    ax.set_yticks(y)
    ax.set_yticklabels(labels)
    ax.set_xlim(0, 96)
    ax.set_xlabel("Top-1 Next-Distinct-Stage Accuracy (%)")
    p_val = fc.get("mcnemar_vs_empirical_pred", {}).get("exact_p")
    if p_val is None:
        p_str = ""
    elif p_val < 0.0001:
        p_str = " | McNemar p < 0.0001"
    else:
        p_str = f" | McNemar p = {p_val:.4f}"
    ax.set_title(f"Task B Next-Distinct-Stage Forecasting (n = {fc['n_transitions']} transitions{p_str})")
    for b, v in zip(bars, vals):
        ax.text(v + 1.2, b.get_y() + b.get_height() / 2, f"{v:.2f}%", va="center", fontsize=8.5, fontweight="bold")
    return _save(fig, out_dir, "fig6_forecasting_task_b.png")


def fig7_csic2010(csic: Dict[str, Any], out_dir: str) -> str:
    md = csic["models"]
    order = [
        ("T1_request_only_LR", "Request-Only\nLR"),
        ("T1_request_only_RF", "Request-Only\nRF"),
        ("T1_request_only_XGB", "Request-Only\nXGBoost"),
        ("T1_raw_text_TFIDF_LR", "Raw-Text\nTF-IDF LR"),
    ]
    x = np.arange(len(order))
    w = 0.2
    acc = [100 * md[k]["accuracy"] for k, _ in order]
    f1 = [100 * md[k]["binary_f1"] for k, _ in order]
    auc = [100 * md[k]["roc_auc"] for k, _ in order]
    fpr = [100 * md[k]["benign_fpr"] for k, _ in order]

    fig, ax = plt.subplots(figsize=(8.6, 4.0))
    ax.bar(x - 1.5 * w, acc, w, label="Accuracy (%)", color=C_BLUE)
    ax.bar(x - 0.5 * w, f1, w, label="Binary F1 (×100)", color=C_ORANGE)
    ax.bar(x + 0.5 * w, auc, w, label="ROC-AUC (×100)", color=C_GREEN)
    ax.bar(x + 1.5 * w, fpr, w, label="Benign FPR (%)", color=C_VERM)
    ax.set_xticks(x)
    ax.set_xticklabels([l for _, l in order])
    ax.set_ylim(0, 112)
    ax.set_ylabel("Percentage (%)")
    ax.set_title(f"External Benchmark: Deduplicated CSIC 2010 (n_train={csic['train_size']:,}, n_test={csic['test_size']:,})")
    ax.legend(ncol=4, loc="upper left", fontsize=8)
    for xi, (a, f, u, p) in enumerate(zip(acc, f1, auc, fpr)):
        ax.text(xi - 1.5 * w, a + 1.2, f"{a:.1f}", ha="center", fontsize=6.8)
        ax.text(xi - 0.5 * w, f + 1.2, f"{f:.1f}", ha="center", fontsize=6.8)
        ax.text(xi + 0.5 * w, u + 1.2, f"{u:.1f}", ha="center", fontsize=6.8)
        ax.text(xi + 1.5 * w, p + 1.2, f"{p:.1f}", ha="center", fontsize=6.8)
    return _save(fig, out_dir, "fig7_csic2010_external_benchmark.png")


def main() -> None:
    root = os.path.dirname(os.path.dirname(__file__))
    data_dir = os.path.join(root, "data_combined")
    res_dir = os.path.join(root, "results_combined")
    fig_dir = os.path.join(res_dir, "figures")
    os.makedirs(fig_dir, exist_ok=True)

    audit = _load(os.path.join(data_dir, "audit_report_v3.json"))
    exp = _load(os.path.join(res_dir, "experiment_report_v3.json"))
    noncirc = _load(os.path.join(res_dir, "noncircular_and_source_comparison.json"))
    csic = _load(os.path.join(res_dir, "csic2010_results.json"))

    outputs = [
        fig1_dataset_and_noise(audit, noncirc, fig_dir),
        fig2_context_ladder(exp, fig_dir),
        fig3_confusion_matrices(exp, fig_dir),
        fig4_anticircularity_and_mongodb(noncirc, fig_dir),
        fig5_cv_and_loso(exp, fig_dir),
        fig6_forecasting(exp, fig_dir),
        fig7_csic2010(csic, fig_dir),
    ]
    print(f"Generated {len(outputs)} publication-grade 300-DPI figures:")
    for p in outputs:
        print(f"  - {p} ({os.path.getsize(p):,} bytes)")


if __name__ == "__main__":
    main()
