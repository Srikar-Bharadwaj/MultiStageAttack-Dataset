"""
Single-command reproducible experiment runner for v3 (Phases 2 & 3).

Runs:
  1. Controlled 4-tier context ladder on holdout_70_15_15 (clean artifact-free features):
       - Tier 1 (stateless, NO context): Logistic Regression, Random Forest, XGBoost-stateless, TF-IDF Char-Ngram LR
       - Tier 2 (windowed, NO recurrence): XGBoost-windowed
       - Tier 3 (causal sequential, multi-seed): LSTM, GRU, Dilated Causal TCN
       - Tier 4 (proposed): Two-Stage Hierarchical Low-FPR Detector + Multi-Task Causal GRU
  2. Full-pipeline artifact ablation (clean vs. +auth_headers vs. +identity_header vs. +position).
  3. 5-fold session-grouped CV (multi-seed) for Tier 1 vs Tier 2 vs Tier 3 vs Tier 4.
  4. Leave-one-tool-out (tool-disjoint) and Cross-App (Juice Shop <-> DVWA) transfer if >=2 tools/apps exist.
  5. Session-level persistence alerting (single-req vs k-of-m) + cluster bootstrap + McNemar forecasting.

Usage:
  python -m modeling.run_experiment --input data_v3/all_sessions.jsonl --splits data_v3/splits_v3.json --out-dir results_v3
"""

from __future__ import annotations

import argparse
import csv
import json
import os
from typing import Any, Dict, List, Optional, Tuple

import numpy as np

from .evaluate_v3 import (
    apply_temperature,
    compute_classification_metrics,
    compute_session_alert_metrics,
    evaluate_next_distinct_stage,
    fit_temperature,
    session_cluster_bootstrap_diff,
)
from .features_v3 import FeatureConfig, build_request_text, extract_session_matrix
from .models_v3 import (
    fit_causal_seq_model,
    fit_hierarchical_low_fpr,
    fit_multitask_causal_model,
    fit_stateless_lr,
    fit_stateless_rf,
    fit_tfidf_lr,
    fit_xgboost,
    predict_causal_seq_proba,
    predict_hierarchical_low_fpr,
    predict_multitask_outputs,
    predict_proba_full,
    predict_xgb_proba,
)


def _load_jsonl(path: str) -> List[Dict[str, Any]]:
    out = []
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                out.append(json.loads(line))
    return out


def _prepare_split(
    sessions: List[Dict[str, Any]],
    cfg: FeatureConfig,
) -> Tuple[List[np.ndarray], List[np.ndarray], np.ndarray, np.ndarray, List[str]]:
    sX = [np.asarray(extract_session_matrix(s, cfg), dtype=np.float32) for s in sessions]
    sy = [np.asarray([int(r["request_stage"]) for r in s["requests"]], dtype=np.int32) for s in sessions]
    flat_X = np.vstack(sX)
    flat_y = np.concatenate(sy)
    texts = [build_request_text(r) for s in sessions for r in s["requests"]]
    return sX, sy, flat_X, flat_y, texts


def _unflatten(arr: np.ndarray, session_y: List[np.ndarray]) -> List[np.ndarray]:
    out = []
    pos = 0
    for ys in session_y:
        n = len(ys)
        out.append(arr[pos:pos + n])
        pos += n
    return out


def _run_ladder_on_split(
    tr_sessions: List[Dict[str, Any]],
    va_sessions: List[Dict[str, Any]],
    te_sessions: List[Dict[str, Any]],
    cfg_clean: FeatureConfig,
    epochs: int = 25,
    seeds: List[int] = [42, 43],
    target_fpr: float = 0.05,
    include_seq: bool = True,
) -> Dict[str, Any]:
    cfg_stateless = FeatureConfig(
        include_context=False,
        include_auth_headers=cfg_clean.include_auth_headers,
        include_identity_header=cfg_clean.include_identity_header,
        include_position=cfg_clean.include_position,
        include_timing=cfg_clean.include_timing,
    )

    _, sy_tr, Xtr_sl, y_tr, txt_tr = _prepare_split(tr_sessions, cfg_stateless)
    _, sy_va, Xva_sl, y_va, _ = _prepare_split(va_sessions, cfg_stateless)
    _, sy_te, Xte_sl, y_te, txt_te = _prepare_split(te_sessions, cfg_stateless)

    sXtr_w, _, Xtr_w, _, _ = _prepare_split(tr_sessions, cfg_clean)
    sXva_w, _, Xva_w, _, _ = _prepare_split(va_sessions, cfg_clean)
    sXte_w, _, Xte_w, _, _ = _prepare_split(te_sessions, cfg_clean)

    results: Dict[str, Any] = {}
    preds_by_model: Dict[str, np.ndarray] = {}

    # --- Tier 1: Truly stateless ---
    for name, fn in [
        ("T1_stateless_LR", lambda: fit_stateless_lr(Xtr_sl, y_tr, seeds[0])),
        ("T1_stateless_RF", lambda: fit_stateless_rf(Xtr_sl, y_tr, seeds[0])),
    ]:
        m = fn()
        p_te = predict_proba_full(m, Xte_sl)
        yp = np.argmax(p_te, axis=1)
        preds_by_model[name] = yp
        results[name] = compute_classification_metrics(y_te, yp, p_te)
        results[name]["session_alerts"] = compute_session_alert_metrics(sy_te, _unflatten(yp, sy_te))

    m_tfidf = fit_tfidf_lr(txt_tr, y_tr, seeds[0])
    p_tf = predict_proba_full(m_tfidf, txt_te)
    yp_tf = np.argmax(p_tf, axis=1)
    preds_by_model["T1_stateless_TFIDF_LR"] = yp_tf
    results["T1_stateless_TFIDF_LR"] = compute_classification_metrics(y_te, yp_tf, p_tf)
    results["T1_stateless_TFIDF_LR"]["session_alerts"] = compute_session_alert_metrics(sy_te, _unflatten(yp_tf, sy_te))

    m_xgb_sl = fit_xgboost(Xtr_sl, y_tr, Xva_sl, y_va, seed=seeds[0])
    p_xgb_sl = predict_xgb_proba(m_xgb_sl, Xte_sl)
    yp_xgb_sl = np.argmax(p_xgb_sl, axis=1)
    preds_by_model["T1_stateless_XGB"] = yp_xgb_sl
    results["T1_stateless_XGB"] = compute_classification_metrics(y_te, yp_xgb_sl, p_xgb_sl)
    results["T1_stateless_XGB"]["session_alerts"] = compute_session_alert_metrics(sy_te, _unflatten(yp_xgb_sl, sy_te))

    # --- Tier 2: Windowed non-recurrent ---
    m_xgb_w = fit_xgboost(Xtr_w, y_tr, Xva_w, y_va, seed=seeds[0])
    p_xgb_va = predict_xgb_proba(m_xgb_w, Xva_w)
    p_xgb_w = predict_xgb_proba(m_xgb_w, Xte_w)
    yp_xgb_w = np.argmax(p_xgb_w, axis=1)
    preds_by_model["T2_windowed_XGB"] = yp_xgb_w
    results["T2_windowed_XGB"] = compute_classification_metrics(y_te, yp_xgb_w, p_xgb_w)
    results["T2_windowed_XGB"]["session_alerts"] = compute_session_alert_metrics(sy_te, _unflatten(yp_xgb_w, sy_te))

    # --- Tier 4a: Hierarchical Low-FPR Detector ---
    hier = fit_hierarchical_low_fpr(Xtr_w, y_tr, Xva_w, y_va, target_fpr=target_fpr, seed=seeds[0])
    yp_h, p_atk_h, p5_h = predict_hierarchical_low_fpr(hier, Xte_w)
    preds_by_model["T4_hierarchical_lowFPR"] = yp_h
    results["T4_hierarchical_lowFPR"] = compute_classification_metrics(y_te, yp_h, p5_h, p_attack_override=p_atk_h)
    results["T4_hierarchical_lowFPR"]["gate_threshold"] = round(hier["threshold"], 4)
    results["T4_hierarchical_lowFPR"]["target_fpr"] = target_fpr
    results["T4_hierarchical_lowFPR"]["session_alerts"] = compute_session_alert_metrics(sy_te, _unflatten(yp_h, sy_te))

    forecast_report = {}
    if include_seq:
        # --- Tier 3: Causal sequence models (multi-seed averaged) ---
        for arch, label in [("lstm", "T3_causal_LSTM"), ("gru", "T3_causal_GRU"), ("tcn", "T3_causal_TCN")]:
            p_te_acc = []
            p_va_acc = []
            for sd in seeds:
                sm, sc = fit_causal_seq_model(arch, sXtr_w, sy_tr, sXva_w, sy_va, seed=sd, epochs=epochs)
                p_va_acc.append(predict_causal_seq_proba(sm, sc, sXva_w))
                p_te_acc.append(predict_causal_seq_proba(sm, sc, sXte_w))
            p_te_m = np.mean(p_te_acc, axis=0)
            yp_m = np.argmax(p_te_m, axis=1)
            preds_by_model[label] = yp_m
            results[label] = compute_classification_metrics(y_te, yp_m, p_te_m)
            results[label]["session_alerts"] = compute_session_alert_metrics(sy_te, _unflatten(yp_m, sy_te))

            if arch == "lstm":
                # Calibrated blend check (XGB windowed + LSTM) with validation-fitted temperature
                p_va_m = np.mean(p_va_acc, axis=0)
                p_ens_va = 0.5 * p_xgb_va + 0.5 * p_va_m
                T_fit = fit_temperature(p_ens_va, y_va)
                p_ens_te = 0.5 * p_xgb_w + 0.5 * p_te_m
                p_ens_cal = apply_temperature(p_ens_te, T_fit)
                yp_ens = np.argmax(p_ens_cal, axis=1)
                preds_by_model["T3_ensemble_XGB_LSTM"] = yp_ens
                results["T3_ensemble_XGB_LSTM"] = compute_classification_metrics(y_te, yp_ens, p_ens_cal)
                results["T3_ensemble_XGB_LSTM"]["fitted_T"] = round(T_fit, 4)
                results["T3_ensemble_XGB_LSTM"]["session_alerts"] = compute_session_alert_metrics(sy_te, _unflatten(yp_ens, sy_te))

        # --- Tier 4b: Proposed Multi-Task Causal Sequence Model ---
        mt_stage_list, mt_bin_list, mt_next_list = [], [], []
        for sd in seeds:
            mt, msc = fit_multitask_causal_model(sXtr_w, sy_tr, sXva_w, sy_va, seed=sd, epochs=epochs)
            outs = predict_multitask_outputs(mt, msc, sXte_w)
            mt_stage_list.append(outs["stage"])
            mt_bin_list.append(outs["binary"])
            mt_next_list.append(outs["next_stage"])
        p_mt_st = np.mean(mt_stage_list, axis=0)
        p_mt_bn = np.mean(mt_bin_list, axis=0)
        p_mt_nx = np.mean(mt_next_list, axis=0)
        yp_mt = np.argmax(p_mt_st, axis=1)
        preds_by_model["T4_multitask_causal_GRU"] = yp_mt
        results["T4_multitask_causal_GRU"] = compute_classification_metrics(y_te, yp_mt, p_mt_st, p_attack_override=p_mt_bn)
        results["T4_multitask_causal_GRU"]["session_alerts"] = compute_session_alert_metrics(sy_te, _unflatten(yp_mt, sy_te))

        forecast_report = evaluate_next_distinct_stage(
            sy_te,
            _unflatten(yp_mt, sy_te),
            _unflatten(p_mt_nx, sy_te),
            sy_tr,
        )
    else:
        forecast_report = evaluate_next_distinct_stage(sy_te, _unflatten(yp_xgb_w, sy_te), None, sy_tr)

    # Paired session-clustered bootstrap comparisons
    boot = {}
    if "T1_stateless_XGB" in preds_by_model and "T2_windowed_XGB" in preds_by_model:
        boot["T2_windowed_vs_T1_stateless_XGB"] = session_cluster_bootstrap_diff(
            sy_te, _unflatten(preds_by_model["T2_windowed_XGB"], sy_te), _unflatten(preds_by_model["T1_stateless_XGB"], sy_te)
        )
    if "T4_multitask_causal_GRU" in preds_by_model and "T1_stateless_XGB" in preds_by_model:
        boot["T4_multitask_vs_T1_stateless_XGB"] = session_cluster_bootstrap_diff(
            sy_te, _unflatten(preds_by_model["T4_multitask_causal_GRU"], sy_te), _unflatten(preds_by_model["T1_stateless_XGB"], sy_te)
        )
    if "T3_ensemble_XGB_LSTM" in preds_by_model and "T2_windowed_XGB" in preds_by_model:
        boot["T3_ensemble_vs_T2_windowed_XGB"] = session_cluster_bootstrap_diff(
            sy_te, _unflatten(preds_by_model["T3_ensemble_XGB_LSTM"], sy_te), _unflatten(preds_by_model["T2_windowed_XGB"], sy_te)
        )

    return {"models": results, "forecasting_task_b": forecast_report, "bootstrap_diffs": boot}


def _write_summary_csv(models: Dict[str, Any], path: str) -> None:
    cols = [
        "model", "n", "accuracy", "macro_f1", "mcc", "benign_fpr",
        "binary_attack_tpr", "roc_auc", "pr_auc",
        "recall_at_fpr_1pct", "recall_at_fpr_5pct", "recall_at_fpr_10pct",
        "ece", "persist_catch_rate", "persist_benign_far",
    ]
    with open(path, "w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=cols)
        w.writeheader()
        for name, m in models.items():
            sa = m.get("session_alerts") or {}
            w.writerow({
                "model": name,
                "n": m.get("n", ""),
                "accuracy": m.get("accuracy", ""),
                "macro_f1": m.get("macro_f1", ""),
                "mcc": m.get("mcc", ""),
                "benign_fpr": m.get("benign_fpr", ""),
                "binary_attack_tpr": m.get("binary_attack_tpr", ""),
                "roc_auc": m.get("roc_auc", ""),
                "pr_auc": m.get("pr_auc", ""),
                "recall_at_fpr_1pct": m.get("recall_at_fpr_1pct", ""),
                "recall_at_fpr_5pct": m.get("recall_at_fpr_5pct", ""),
                "recall_at_fpr_10pct": m.get("recall_at_fpr_10pct", ""),
                "ece": m.get("ece", ""),
                "persist_catch_rate": sa.get("persist_catch_rate", ""),
                "persist_benign_far": sa.get("persist_benign_far", ""),
            })


def main() -> None:
    parser = argparse.ArgumentParser(description="Run v3 4-tier ladder, ablations, CV, tool-disjoint & cross-app eval.")
    parser.add_argument("--input", required=True)
    parser.add_argument("--splits", required=True)
    parser.add_argument("--out-dir", default="results_v3")
    parser.add_argument("--epochs", type=int, default=25)
    parser.add_argument("--seeds", type=int, nargs="+", default=[42, 43])
    parser.add_argument("--target-fpr", type=float, default=0.05)
    parser.add_argument("--skip-cv", action="store_true")
    parser.add_argument("--fast", action="store_true", help="Skip neural seq models in ablations/CV for quick smoke check")
    args = parser.parse_args()

    os.makedirs(args.out_dir, exist_ok=True)
    sessions = _load_jsonl(args.input)
    with open(args.splits, "r", encoding="utf-8") as fh:
        splits = json.load(fh)

    sess_by_id = {s["session_id"]: s for s in sessions}
    hold_map = splits["holdout_70_15_15"]
    tr_s = [sess_by_id[sid] for sid, sp in hold_map.items() if sp == "train" and sid in sess_by_id]
    va_s = [sess_by_id[sid] for sid, sp in hold_map.items() if sp == "validation" and sid in sess_by_id]
    te_s = [sess_by_id[sid] for sid, sp in hold_map.items() if sp == "test" and sid in sess_by_id]

    clean_cfg = FeatureConfig(
        include_context=True,
        include_auth_headers=False,
        include_identity_header=False,
        include_position=False,
        include_timing=True,
    )

    full_report: Dict[str, Any] = {
        "feature_config_clean": clean_cfg.feature_names(),
        "num_features_clean": len(clean_cfg.feature_names()),
        "holdout_clean": _run_ladder_on_split(
            tr_s, va_s, te_s, clean_cfg, epochs=args.epochs, seeds=args.seeds,
            target_fpr=args.target_fpr, include_seq=True,
        ),
        "artifact_ablations": {},
        "cv_5fold": {},
        "leave_one_tool_out": {},
        "cross_app": {},
    }
    _write_summary_csv(full_report["holdout_clean"]["models"], os.path.join(args.out_dir, "holdout_clean_summary.csv"))

    # Full-pipeline artifact ablations (R1 #7 / R2 #8)
    for ab_name, ab_cfg in [
        ("with_auth_headers", FeatureConfig(True, True, False, False, True)),
        ("with_identity_and_auth", FeatureConfig(True, True, True, False, True)),
        ("with_position_and_headers", FeatureConfig(True, True, True, True, True)),
        ("no_timing", FeatureConfig(True, False, False, False, False)),
    ]:
        full_report["artifact_ablations"][ab_name] = _run_ladder_on_split(
            tr_s, va_s, te_s, ab_cfg, epochs=args.epochs, seeds=args.seeds[:1],
            target_fpr=args.target_fpr, include_seq=not args.fast,
        )["models"]

    # 5-fold session-grouped CV
    if not args.skip_cv:
        fold_map = splits["stratified_session_5fold"]
        fold_runs = []
        for f in range(5):
            f_te = [sess_by_id[sid] for sid, ff in fold_map.items() if ff == f and sid in sess_by_id]
            f_va = [sess_by_id[sid] for sid, ff in fold_map.items() if ff == ((f + 1) % 5) and sid in sess_by_id]
            f_tr = [sess_by_id[sid] for sid, ff in fold_map.items() if ff not in (f, (f + 1) % 5) and sid in sess_by_id]
            if not f_tr or not f_va or not f_te:
                continue
            fr = _run_ladder_on_split(
                f_tr, f_va, f_te, clean_cfg, epochs=args.epochs, seeds=args.seeds if not args.fast else args.seeds[:1],
                target_fpr=args.target_fpr, include_seq=not args.fast,
            )
            fold_runs.append(fr["models"])
        if fold_runs:
            agg = {}
            for mname in fold_runs[0].keys():
                accs = [fr[mname]["accuracy"] for fr in fold_runs if mname in fr]
                f1s = [fr[mname]["macro_f1"] for fr in fold_runs if mname in fr]
                fprs = [fr[mname]["benign_fpr"] for fr in fold_runs if mname in fr]
                agg[mname] = {
                    "accuracy_mean": round(float(np.mean(accs)), 4),
                    "accuracy_std": round(float(np.std(accs)), 4),
                    "macro_f1_mean": round(float(np.mean(f1s)), 4),
                    "macro_f1_std": round(float(np.std(f1s)), 4),
                    "benign_fpr_mean": round(float(np.mean(fprs)), 4),
                    "benign_fpr_std": round(float(np.std(fprs)), 4),
                }
            full_report["cv_5fold"] = {"n_folds": len(fold_runs), "summary": agg}

    # Cross-application transfer (Juice Shop <-> DVWA)
    for held_app, app_map in (splits.get("cross_app") or {}).items():
        ca_te = [sess_by_id[sid] for sid, sp in app_map.items() if sp == "test" and sid in sess_by_id]
        ca_all_tr = [sess_by_id[sid] for sid, sp in app_map.items() if sp == "train" and sid in sess_by_id]
        if len(ca_all_tr) >= 10 and len(ca_te) >= 5:
            cut = max(2, int(0.8 * len(ca_all_tr)))
            full_report["cross_app"][f"test_on_{held_app}"] = _run_ladder_on_split(
                ca_all_tr[:cut], ca_all_tr[cut:], ca_te, clean_cfg,
                epochs=args.epochs, seeds=args.seeds[:1], target_fpr=args.target_fpr,
                include_seq=not args.fast,
            )["models"]

    # Leave-one-tool-out transfer
    for held_tool, t_map in (splits.get("leave_one_tool_out") or {}).items():
        lt_te = [sess_by_id[sid] for sid, sp in t_map.items() if sp == "test" and sid in sess_by_id]
        lt_all_tr = [sess_by_id[sid] for sid, sp in t_map.items() if sp == "train" and sid in sess_by_id]
        if len(lt_all_tr) >= 10 and len(lt_te) >= 5:
            cut = max(2, int(0.8 * len(lt_all_tr)))
            full_report["leave_one_tool_out"][f"test_on_{held_tool}"] = _run_ladder_on_split(
                lt_all_tr[:cut], lt_all_tr[cut:], lt_te, clean_cfg,
                epochs=args.epochs, seeds=args.seeds[:1], target_fpr=args.target_fpr,
                include_seq=not args.fast,
            )["models"]

    out_json = os.path.join(args.out_dir, "experiment_report_v3.json")
    with open(out_json, "w", encoding="utf-8") as fh:
        json.dump(full_report, fh, indent=2)

    print(f"=== Holdout Clean (Artifact-Free, {len(clean_cfg.feature_names())} features) ===")
    for mname, m in full_report["holdout_clean"]["models"].items():
        print(f"  {mname:26s} | acc={m['accuracy']:.4f} | F1={m['macro_f1']:.4f} | MCC={m['mcc']:.4f} | FPR={m['benign_fpr']:.4f} | AUC={m.get('roc_auc', 0):.4f} | R@5%={m.get('recall_at_fpr_5pct', 0):.4f}")
    print(f"\nForecasting Task B: {full_report['holdout_clean']['forecasting_task_b']}")
    print(f"Saved full report -> {out_json}")


if __name__ == "__main__":
    main()
