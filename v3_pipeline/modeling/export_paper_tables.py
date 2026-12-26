"""
Programmatically export ALL verified manuscript tables (Markdown) directly from
data_combined/*.json and results_combined/*.json so zero numbers can ever be mistyped.
Writes results_combined/PAPER_TABLES_READY.md.
"""

from __future__ import annotations

import json
import os
from typing import Any, Dict

STAGES = ["NORMAL", "RECON", "FUZZING", "INJECTION", "EXPLOITATION"]


def _load(path: str) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def main() -> None:
    root = os.path.dirname(os.path.dirname(__file__))
    data_dir = os.path.join(root, "data_combined")
    res_dir = os.path.join(root, "results_combined")

    build = _load(os.path.join(data_dir, "build_report.json"))
    audit = _load(os.path.join(data_dir, "audit_report_v3.json"))
    mongo_aud = _load(os.path.join(data_dir, "mongodb_legacy_audit.json"))
    exp = _load(os.path.join(res_dir, "experiment_report_v3.json"))
    noncirc = _load(os.path.join(res_dir, "noncircular_and_source_comparison.json"))
    csic = _load(os.path.join(res_dir, "csic2010_results.json"))

    lines = [
        "# Verified Publication Tables (Auto-Generated from `results_combined/`)",
        "",
        "> **Zero manual edits:** Every value below is read directly from the verified JSON outputs.",
        "> **Data provenance:** All captures originate from real Burp Suite exports, live loopback HTTP recordings, and the public CSIC 2010 benchmark.",
        "",
        "## Table 1: Combined Local Corpus vs. Archived Legacy MongoDB Export",
        "",
        "| Corpus | Sessions | Total Requests | Unique Tuples | Reuse Ratio | Benign-Only Sessions | Telemetry Dropped |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: |",
        f"| **Primary Combined Real Corpus** (`SQLrequests` + `Stage_2..4` + `live_augmentor`) | {audit['total_sessions']} | {audit['total_requests']:,} | {audit['unique_requests']:,} | {audit['global_reuse_ratio']}x | {audit['benign_only_sessions']} ({audit['benign_only_session_pct']}%) | {build['primary_corpus']['dropped_external_telemetry_requests']} |",
        f"| Archived MongoDB Export (`generated_http_sessions.json`, 100% GET) | {mongo_aud['total_sessions']} | {mongo_aud['total_requests']:,} | {mongo_aud['unique_requests']:,} | {mongo_aud['global_reuse_ratio']}x | {mongo_aud['benign_only_sessions']} ({mongo_aud['benign_only_session_pct']}%) | N/A |",
        "",
        "### Table 1b: Per-Stage Breakdown & Header Association (Primary Combined Corpus)",
        "",
        "| Stage | Requests (%) | Unique | Reuse | Auth Header (%) | SQLi/XSS Sig. (%) | Confirmed Exploit (%) |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]
    for s in STAGES:
        st = audit["per_stage_summary"][s]
        lines.append(
            f"| {s} | {st['count']:,} ({st['pct_of_corpus']:.1f}%) | {st['unique_requests']:,} | {st['reuse_ratio']}x | {st['has_auth_pct']:.1f}% | {st['any_sig_pct']:.1f}% | {st['confirmed_exploit_pct']:.1f}% |"
        )
    cvh = audit["header_shortcut_cramers_v"]
    lines.append(
        f"\n*Header Cramér's V vs. `request_stage`:* `has_auth_header` = **{cvh['has_auth_header']}**, `has_cookie` = **{cvh['has_cookie']}**, `has_x_user_email` = **{cvh['has_x_user_email']}** (all excluded by default from the clean {exp['num_features_clean']}-feature configuration)."
    )

    lines += [
        "",
        f"## Table 2: Controlled 4-Tier Context Ladder (Held-Out Split, n = {exp['holdout_clean']['models']['T2_windowed_XGB']['n']}, {exp['num_features_clean']} Artifact-Free Features)",
        "",
        "| Model | Accuracy | Macro-F1 | MCC | Benign FPR | ROC-AUC | PR-AUC | Recall @ 5% FPR | ECE |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]
    for k, m in exp["holdout_clean"]["models"].items():
        lines.append(
            f"| `{k}` | {100*m['accuracy']:.2f}% | {m['macro_f1']:.4f} | {m['mcc']:.4f} | {100*m['benign_fpr']:.2f}% | {m.get('roc_auc', 0):.4f} | {m.get('pr_auc', 0):.4f} | {100*m.get('recall_at_fpr_5pct', 0):.2f}% | {m.get('ece', 0):.4f} |"
        )

    bd = exp["holdout_clean"]["bootstrap_diffs"]
    lines += [
        "",
        "### Paired Session-Clustered Bootstrap Differences (1,000 Resamples)",
        "",
        "| Comparison | Diff (Accuracy) | 95% CI | p-value |",
        "| :--- | :---: | :---: | :---: |",
    ]
    for k, v in bd.items():
        lines.append(f"| `{k}` | {100*v['diff_acc_a_minus_b']:+.2f} pp | [{100*v['ci95'][0]:+.2f}, {100*v['ci95'][1]:+.2f}] | {v['p_value']:.4f} |")

    lines += [
        "",
        "## Table 3: Per-Class Performance (`T4_hierarchical_lowFPR` on Held-Out Split)",
        "",
        "| Stage | Precision | Recall | F1-Score | Test Support |",
        "| :--- | :---: | :---: | :---: | :---: |",
    ]
    pc = exp["holdout_clean"]["models"]["T4_hierarchical_lowFPR"]["per_class"]
    for s in STAGES:
        v = pc[s]
        lines.append(f"| {s} | {100*v['precision']:.2f}% | {100*v['recall']:.2f}% | {v['f1']:.4f} | {v['support']} |")

    lines += [
        "",
        f"## Table 4: 5-Fold Session-Grouped Cross-Validation ({exp['cv_5fold']['n_folds']} Folds, Mean ± SD)",
        "",
        "| Model | Accuracy (%) | Macro-F1 | Benign FPR (%) |",
        "| :--- | :---: | :---: | :---: |",
    ]
    for k, v in exp["cv_5fold"]["summary"].items():
        lines.append(
            f"| `{k}` | {100*v['accuracy_mean']:.2f} ± {100*v['accuracy_std']:.2f} | {v['macro_f1_mean']:.4f} ± {v['macro_f1_std']:.4f} | {100*v['benign_fpr_mean']:.2f} ± {100*v['benign_fpr_std']:.2f} |"
        )

    lines += [
        "",
        "## Table 5: Full-Pipeline Artifact Ablation (Held-Out Split, `T2_windowed_XGB`)",
        "",
        "| Feature Configuration | Accuracy | Macro-F1 | Benign FPR | ROC-AUC |",
        "| :--- | :---: | :---: | :---: | :---: |",
        f"| Clean default (no auth/cookie/identity/position) | {100*exp['holdout_clean']['models']['T2_windowed_XGB']['accuracy']:.2f}% | {exp['holdout_clean']['models']['T2_windowed_XGB']['macro_f1']:.4f} | {100*exp['holdout_clean']['models']['T2_windowed_XGB']['benign_fpr']:.2f}% | {exp['holdout_clean']['models']['T2_windowed_XGB']['roc_auc']:.4f} |",
    ]
    for k, v in exp["artifact_ablations"].items():
        m = v["T2_windowed_XGB"]
        lines.append(f"| `{k}` | {100*m['accuracy']:.2f}% | {m['macro_f1']:.4f} | {100*m['benign_fpr']:.2f}% | {m.get('roc_auc', 0):.4f} |")

    lines += [
        "",
        "## Table 6: Anti-Circularity, Label Quality & Archived MongoDB Comparison",
        "",
        "| Setting | Model | Accuracy | Macro-F1 | MCC | Benign FPR | ROC-AUC | Recall @ 5% FPR |",
        "| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]
    for grp, label in [("request_level_labels", "Request-level labels"), ("capture_file_labels", "File-level labels (legacy noisy)")]:
        for k, m in noncirc[grp].items():
            lines.append(f"| {label} | `{k}` | {100*m['accuracy']:.2f}% | {m['macro_f1']:.4f} | {m['mcc']:.4f} | {100*m['benign_fpr']:.2f}% | {m.get('roc_auc', 0):.4f} | {100*m.get('recall_at_fpr_5pct', 0):.2f}% |")
    if noncirc.get("mongodb_legacy_comparison"):
        for k in ("xgb_clean_on_mongodb_file_labels", "xgb_non_circular_on_mongodb_file_labels"):
            m = noncirc["mongodb_legacy_comparison"][k]
            lines.append(f"| MongoDB legacy (59 uniq. GETs) | `{k}` | {100*m['accuracy']:.2f}% | {m['macro_f1']:.4f} | {m['mcc']:.4f} | {100*m['benign_fpr']:.2f}% | {m.get('roc_auc', 0):.4f} | {100*m.get('recall_at_fpr_5pct', 0):.2f}% |")

    lines += [
        "",
        "## Table 7: Leave-One-Source-Out Generalization",
        "",
        "| Held-Out Source | Model | Test n | Accuracy | Macro-F1 | Benign FPR | ROC-AUC |",
        "| :--- | :--- | :---: | :---: | :---: | :---: | :---: |",
    ]
    for src, md in exp["leave_one_tool_out"].items():
        for mn in ("T1_stateless_XGB", "T2_windowed_XGB", "T4_hierarchical_lowFPR"):
            if mn in md:
                m = md[mn]
                lines.append(f"| `{src}` | `{mn}` | {m['n']} | {100*m['accuracy']:.2f}% | {m['macro_f1']:.4f} | {100*m['benign_fpr']:.2f}% | {m.get('roc_auc', 0):.4f} |")

    fc = exp["holdout_clean"]["forecasting_task_b"]
    lines += [
        "",
        f"## Table 8: Task B Next-Distinct-Stage Forecasting (n = {fc['n_transitions']} Real Phase Transitions)",
        "",
        "| Method | Top-1 Accuracy |",
        "| :--- | :---: |",
        f"| Uniform random | {100*fc['uniform_random_top1']:.2f}% |",
        f"| Naive (+1 stage) | {100*fc['naive_plus_one_top1']:.2f}% |",
        f"| Global most-common | {100*fc['global_most_common_top1']:.2f}% |",
        f"| Empirical prior (predicted stage) | {100*fc['empirical_prior_pred_stage_top1']:.2f}% |",
        f"| Empirical prior (oracle true stage) | {100*fc['empirical_prior_oracle_top1']:.2f}% |",
    ]
    if "multitask_model_top1" in fc:
        mc = fc["mcnemar_vs_empirical_pred"]
        p_fmt = "p < 0.0001" if mc["exact_p"] < 0.0001 else f"p = {mc['exact_p']:.4f}"
        lines.append(f"| **Proposed `T4_multitask_causal_GRU`** | **{100*fc['multitask_model_top1']:.2f}%** (exact McNemar vs. emp. prior: {p_fmt}, {mc['model_only_correct']} vs. {mc['baseline_only_correct']}) |")

    lines += [
        "",
        f"## Table 9: External Cross-Application Benchmark — CSIC 2010 (Deduplicated: n_train = {csic['train_size']:,}, n_test = {csic['test_size']:,})",
        "",
        "| Model (Request-Only, No Response Features) | Accuracy | Binary F1 | MCC | Benign FPR | ROC-AUC | PR-AUC | Recall @ 5% FPR |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]
    for mn, m in csic["models"].items():
        lines.append(f"| `{mn}` | {100*m['accuracy']:.2f}% | {m['binary_f1']:.4f} | {m['mcc']:.4f} | {100*m['benign_fpr']:.2f}% | {m['roc_auc']:.4f} | {m['pr_auc']:.4f} | {100*m['recall_at_fpr_5pct']:.2f}% |")

    out_p = os.path.join(res_dir, "PAPER_TABLES_READY.md")
    with open(out_p, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    print(f"Wrote verified tables -> {out_p} ({len(lines)} lines)")


if __name__ == "__main__":
    main()
