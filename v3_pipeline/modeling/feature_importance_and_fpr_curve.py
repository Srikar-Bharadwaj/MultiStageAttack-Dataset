"""Feature-importance, FPR operating-point curve, and recon_path_hint diagnostic.

Strictly runs on the real verified corpus (data_combined/all_sessions.jsonl)
using the exact holdout ordering of run_experiment.py (seed=42).
"""
from __future__ import annotations

import json
import pathlib
from typing import Any, Dict, List

import numpy as np
from sklearn.metrics import precision_recall_fscore_support, roc_curve

from .evaluate_v3 import compute_classification_metrics
from .features_v3 import FeatureConfig, extract_session_matrix
from .models_v3 import fit_hierarchical_low_fpr, fit_xgboost, predict_hierarchical_low_fpr, predict_xgb_proba

BASE = pathlib.Path(__file__).resolve().parent.parent


def _load_jsonl(path: pathlib.Path) -> List[Dict[str, Any]]:
    return [json.loads(ln) for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]


def _prepare(sessions: List[Dict[str, Any]], cfg: FeatureConfig):
    sX = [np.asarray(extract_session_matrix(s, cfg), dtype=np.float32) for s in sessions]
    sy = [np.asarray([int(r["request_stage"]) for r in s["requests"]], dtype=np.int32) for s in sessions]
    return np.vstack(sX), np.concatenate(sy)


def main() -> None:
    data_dir = BASE / "data_combined"
    out_dir = BASE / "results_combined"
    sessions = _load_jsonl(data_dir / "all_sessions.jsonl")
    splits = json.loads((data_dir / "splits_v3.json").read_text(encoding="utf-8"))
    ho = splits["holdout_70_15_15"]
    sess_by_id = {s["session_id"]: s for s in sessions}

    tr_s = [sess_by_id[sid] for sid, sp in ho.items() if sp == "train" and sid in sess_by_id]
    va_s = [sess_by_id[sid] for sid, sp in ho.items() if sp == "validation" and sid in sess_by_id]
    te_s = [sess_by_id[sid] for sid, sp in ho.items() if sp == "test" and sid in sess_by_id]

    cfg = FeatureConfig(include_context=True)
    fnames = cfg.feature_names()
    Xtr, ytr = _prepare(tr_s, cfg)
    Xva, yva = _prepare(va_s, cfg)
    Xte, yte = _prepare(te_s, cfg)

    # 1. Exact reproduction of T2_windowed_XGB
    m_w = fit_xgboost(Xtr, ytr, Xva, yva, seed=42)
    p_w = predict_xgb_proba(m_w, Xte)
    yp_w = np.argmax(p_w, axis=1)
    mw_check = compute_classification_metrics(yte, yp_w, p_w)
    assert mw_check["accuracy"] == 0.9398 and mw_check["benign_fpr"] == 0.0767

    # XGBoost gain importance (normalized to %)
    booster = m_w.get_booster()
    gain_raw = booster.get_score(importance_type="gain")
    total_gain = sum(gain_raw.values()) or 1.0
    imp_list = []
    for i, nm in enumerate(fnames):
        g = float(gain_raw.get(f"f{i}", 0.0))
        imp_list.append({
            "feature": nm,
            "is_context": i >= (len(fnames) - 9),
            "gain_pct": round(100.0 * g / total_gain, 2),
        })
    imp_list.sort(key=lambda d: d["gain_pct"], reverse=True)
    context_gain_share = round(sum(d["gain_pct"] for d in imp_list if d["is_context"]), 2)

    # 2. Hierarchical low-FPR operating-point sweep (target_fpr in 1%, 2%, 5%, 10%)
    op_rows = []
    for tgt in (0.01, 0.02, 0.05, 0.10):
        hier = fit_hierarchical_low_fpr(Xtr, ytr, Xva, yva, target_fpr=tgt, seed=42)
        yp_h, p_atk_h, p5_h = predict_hierarchical_low_fpr(hier, Xte)
        mh = compute_classification_metrics(yte, yp_h, p5_h, p_attack_override=p_atk_h)
        op_rows.append({
            "target_val_fpr": tgt,
            "gate_threshold": round(float(hier["threshold"]), 4),
            "test_accuracy": mh["accuracy"],
            "test_macro_f1": mh["macro_f1"],
            "test_mcc": mh["mcc"],
            "test_benign_fpr": mh["benign_fpr"],
            "test_binary_attack_tpr": mh["binary_attack_tpr"],
        })

    # 3. Diagnostic ablation: drop recon_path_hint & admin_path (which drove whoami/config FPs)
    drop_cols = {"recon_path_hint", "admin_path"}
    keep_idx = [i for i, nm in enumerate(fnames) if nm not in drop_cols]
    m_nr = fit_xgboost(Xtr[:, keep_idx], ytr, Xva[:, keep_idx], yva, seed=42)
    p_nr = predict_xgb_proba(m_nr, Xte[:, keep_idx])
    yp_nr = np.argmax(p_nr, axis=1)
    mnr = compute_classification_metrics(yte, yp_nr, p_nr)

    # Count how many benign test FPs occurred specifically on /rest/user/whoami before vs after
    whoami_mask = np.asarray([
        (int(r["request_stage"]) == 0 and "/rest/user/whoami" in (r.get("path") or "").lower())
        for s in te_s for r in s["requests"]
    ])
    whoami_total = int(whoami_mask.sum())
    whoami_fp_before = int((yp_w[whoami_mask] > 0).sum())
    whoami_fp_after = int((yp_nr[whoami_mask] > 0).sum())

    # 4. Verify Recall @ 1%/2%/5%/10% FPR for T2_windowed_XGB
    y_bin = (yte > 0).astype(int)
    p_atk_w = 1.0 - p_w[:, 0]
    fpr_arr, tpr_arr, _ = roc_curve(y_bin, p_atk_w)
    roc_ops = {}
    for tgt in (0.01, 0.02, 0.05, 0.10):
        idx = np.where(fpr_arr <= tgt)[0]
        roc_ops[f"recall_at_{int(tgt*100)}pct_fpr"] = round(float(tpr_arr[idx[-1]]), 4) if len(idx) else 0.0

    # 5. Also verify 5-fold CV for T4_hierarchical_lowFPR across target_fpr in (0.01, 0.02, 0.05, 0.10)
    folds = splits["stratified_session_5fold"]
    cv_op_summary = []
    for tgt in (0.01, 0.02, 0.05, 0.10):
        accs, f1s, fprs, tprs = [], [], [], []
        for k in range(5):
            # Match run_experiment.py lines 323-325 exact stratified fold rotation!
            f_te = [sess_by_id[sid] for sid, fk in folds.items() if fk == k and sid in sess_by_id]
            f_va = [sess_by_id[sid] for sid, fk in folds.items() if fk == ((k + 1) % 5) and sid in sess_by_id]
            f_tr = [sess_by_id[sid] for sid, fk in folds.items() if fk not in (k, (k + 1) % 5) and sid in sess_by_id]
            fx_tr, fy_tr = _prepare(f_tr, cfg)
            fx_va, fy_va = _prepare(f_va, cfg)
            fx_te, fy_te = _prepare(f_te, cfg)
            hier = fit_hierarchical_low_fpr(fx_tr, fy_tr, fx_va, fy_va, target_fpr=tgt, seed=42)
            hyp, hp_atk, hp5 = predict_hierarchical_low_fpr(hier, fx_te)
            mh = compute_classification_metrics(fy_te, hyp, hp5, p_attack_override=hp_atk)
            accs.append(mh["accuracy"])
            f1s.append(mh["macro_f1"])
            fprs.append(mh["benign_fpr"])
            tprs.append(mh["binary_attack_tpr"])
        row = {
            "target_val_fpr": tgt,
            "cv_acc_mean": round(float(np.mean(accs)), 4),
            "cv_acc_std": round(float(np.std(accs)), 4),
            "cv_f1_mean": round(float(np.mean(f1s)), 4),
            "cv_f1_std": round(float(np.std(f1s)), 4),
            "cv_fpr_mean": round(float(np.mean(fprs)), 4),
            "cv_fpr_std": round(float(np.std(fprs)), 4),
            "cv_tpr_mean": round(float(np.mean(tprs)), 4),
            "cv_tpr_std": round(float(np.std(tprs)), 4),
        }
        if tgt == 0.05:
            print(f"Verify CV 5% FPR: acc={row['cv_acc_mean']} fpr={row['cv_fpr_mean']}")
            assert row["cv_acc_mean"] == 0.9232 and row["cv_fpr_mean"] == 0.066
        cv_op_summary.append(row)

    report = {
        "feature_count": len(fnames),
        "context_features_gain_share_pct": context_gain_share,
        "top_15_xgb_gain_features": imp_list[:15],
        "t2_xgb_roc_operating_points_holdout": roc_ops,
        "t4_hierarchical_operating_curve_holdout": op_rows,
        "t4_hierarchical_operating_curve_cv5": cv_op_summary,
        "drop_recon_and_admin_path_diagnostic": {
            "dropped_features": sorted(drop_cols),
            "remaining_features": len(keep_idx),
            "baseline_T2_windowed_XGB": {
                "accuracy": mw_check["accuracy"],
                "macro_f1": mw_check["macro_f1"],
                "benign_fpr": mw_check["benign_fpr"],
                "whoami_benign_total": whoami_total,
                "whoami_benign_fp": whoami_fp_before,
            },
            "without_recon_and_admin_path": {
                "accuracy": mnr["accuracy"],
                "macro_f1": mnr["macro_f1"],
                "benign_fpr": mnr["benign_fpr"],
                "whoami_benign_total": whoami_total,
                "whoami_benign_fp": whoami_fp_after,
            },
        },
    }

    (out_dir / "feature_importance_and_fpr_curve.json").write_text(json.dumps(report, indent=2), encoding="utf-8")

    # Save concise markdown summary
    md = [
        "# Feature Importance, FPR Operating Curve & Path-Heuristic Diagnostic",
        "",
        "> Auto-generated from `data_combined/all_sessions.jsonl` (exact Table 2 holdout ordering, seed `42`).",
        "",
        f"## 1. Top 15 `T2_windowed_XGB` Gain Features (9 Causal Context Features Share: **{context_gain_share:.2f}%**)",
        "",
        "| Rank | Feature | Type | Normalized Gain (%) |",
        "| :---: | :--- | :---: | :---: |",
    ]
    for i, d in enumerate(imp_list[:15], 1):
        md.append(f"| {i} | `{d['feature']}` | {'Context' if d['is_context'] else 'Request/Resp'} | {d['gain_pct']:.2f}% |")

    md += [
        "",
        "## 2. `T4_hierarchical_lowFPR` Calibration Curve (Validation Target FPR → Unseen Performance)",
        "",
        f"### Held-Out Split (`n = {len(yte)}`)",
        "| Target Val FPR | Threshold τ | Accuracy | Macro-F1 | MCC | Benign FPR | Binary Attack TPR |",
        "| :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]
    for r in op_rows:
        md.append(f"| {r['target_val_fpr']*100:.0f}% | {r['gate_threshold']:.4f} | {r['test_accuracy']*100:.2f}% | {r['test_macro_f1']:.4f} | {r['test_mcc']:.4f} | {r['test_benign_fpr']*100:.2f}% | {r['test_binary_attack_tpr']*100:.2f}% |")

    md += [
        "",
        "### 5-Fold Session-Grouped CV (Mean ± SD)",
        "| Target Val FPR | CV Accuracy (%) | CV Macro-F1 | CV Benign FPR (%) | CV Binary Attack TPR (%) |",
        "| :---: | :---: | :---: | :---: | :---: |",
    ]
    for r in cv_op_summary:
        md.append(f"| {r['target_val_fpr']*100:.0f}% | {r['cv_acc_mean']*100:.2f} ± {r['cv_acc_std']*100:.2f} | {r['cv_f1_mean']:.4f} ± {r['cv_f1_std']:.4f} | {r['cv_fpr_mean']*100:.2f} ± {r['cv_fpr_std']*100:.2f} | {r['cv_tpr_mean']*100:.2f} ± {r['cv_tpr_std']*100:.2f} |")

    md += [
        "",
        "## 3. Path-Heuristic Diagnostic (Dropping `recon_path_hint` & `admin_path`)",
        "",
        "| Model | Features | Accuracy | Macro-F1 | Benign FPR | `/rest/user/whoami` FPs |",
        "| :--- | :---: | :---: | :---: | :---: | :---: |",
        f"| `T2_windowed_XGB` (clean 46) | 46 | {mw_check['accuracy']*100:.2f}% | {mw_check['macro_f1']:.4f} | {mw_check['benign_fpr']*100:.2f}% | {whoami_fp_before}/{whoami_total} |",
        f"| Without `recon_path_hint`, `admin_path` | {len(keep_idx)} | {mnr['accuracy']*100:.2f}% | {mnr['macro_f1']:.4f} | {mnr['benign_fpr']*100:.2f}% | {whoami_fp_after}/{whoami_total} |",
        "",
    ]
    (out_dir / "FEATURE_IMPORTANCE_AND_FPR_CURVE.md").write_text("\n".join(md), encoding="utf-8")
    print("Saved -> feature_importance_and_fpr_curve.json & FEATURE_IMPORTANCE_AND_FPR_CURVE.md")
    print(f"Context gain share: {context_gain_share:.2f}% | Drop recon/admin -> acc={mnr['accuracy']} fpr={mnr['benign_fpr']} whoami_fp={whoami_fp_before}->{whoami_fp_after}")


if __name__ == "__main__":
    main()
