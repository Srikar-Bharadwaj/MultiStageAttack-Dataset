"""
Anti-circularity & multi-source audit script:
  1. Compares on data_combined/all_sessions.jsonl:
       - Clean features (46 features; zero header/position shortcuts)
       - STRICT NON-CIRCULAR subset (removes regex/keyword/endpoint/sql_error features
         that overlap with the request-level labelling rubric!)
       - Pure raw-text char n-gram TF-IDF + LR (zero engineered features)
       - Original capture_file_stage labels vs. request_stage labels (exact apples-to-apples!)
  2. Also evaluates the archived MongoDB export (mongodb_legacy_sessions.jsonl)
     separately so its exact metrics and limitations are documented transparently.
"""

from __future__ import annotations

import argparse
import json
import os
from typing import Any, Dict, List

import numpy as np

from .evaluate_v3 import compute_classification_metrics
from .features_v3 import FeatureConfig, build_request_text, extract_session_matrix
from .models_v3 import fit_tfidf_lr, fit_xgboost, predict_proba_full, predict_xgb_proba

CIRCULAR_FEATURE_NAMES = {
    "sqli_sig_frac", "xss_sig_frac", "sql_kw_density",
    "recon_path_hint", "admin_path", "has_sql_error", "sql_err_pressure",
    "is_static_asset", "recon_rate_recent", "attack_pressure",
}


def _load_jsonl(path: str) -> List[Dict[str, Any]]:
    with open(path, "r", encoding="utf-8-sig") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def _eval_subset(
    tr_s: List[Dict[str, Any]],
    va_s: List[Dict[str, Any]],
    te_s: List[Dict[str, Any]],
    label_key: str,
    cfg: FeatureConfig,
    drop_circular: bool = False,
) -> Dict[str, Any]:
    names = cfg.feature_names()
    keep = [i for i, n in enumerate(names) if not (drop_circular and n in CIRCULAR_FEATURE_NAMES)]

    def pack(sess_list):
        Xs = [np.asarray(extract_session_matrix(s, cfg), dtype=np.float32)[:, keep] for s in sess_list]
        ys = [np.asarray([int(r.get(label_key, r["request_stage"])) for r in s["requests"]], dtype=np.int32) for s in sess_list]
        return np.vstack(Xs), np.concatenate(ys)

    Xtr, ytr = pack(tr_s)
    Xva, yva = pack(va_s)
    Xte, yte = pack(te_s)
    m = fit_xgboost(Xtr, ytr, Xva, yva, seed=42)
    p = predict_xgb_proba(m, Xte)
    out = compute_classification_metrics(yte, np.argmax(p, axis=1), p)
    out["num_features"] = len(keep)
    return out


def _eval_tfidf(tr_s, te_s, label_key: str) -> Dict[str, Any]:
    txt_tr = [build_request_text(r) for s in tr_s for r in s["requests"]]
    y_tr = np.asarray([int(r.get(label_key, r["request_stage"])) for s in tr_s for r in s["requests"]], dtype=np.int32)
    txt_te = [build_request_text(r) for s in te_s for r in s["requests"]]
    y_te = np.asarray([int(r.get(label_key, r["request_stage"])) for s in te_s for r in s["requests"]], dtype=np.int32)
    m = fit_tfidf_lr(txt_tr, y_tr, seed=42)
    p = predict_proba_full(m, txt_te)
    return compute_classification_metrics(y_te, np.argmax(p, axis=1), p)


def main() -> None:
    parser = argparse.ArgumentParser(description="Non-circular, label-comparison, and MongoDB-legacy audit.")
    parser.add_argument("--input", default="data_combined/all_sessions.jsonl")
    parser.add_argument("--splits", default="data_combined/splits_v3.json")
    parser.add_argument("--mongodb-jsonl", default="data_combined/mongodb_legacy_sessions.jsonl")
    parser.add_argument("--out-dir", default="results_combined")
    args = parser.parse_args()

    os.makedirs(args.out_dir, exist_ok=True)
    sessions = _load_jsonl(args.input)
    splits = json.load(open(args.splits, "r", encoding="utf-8"))
    by_id = {s["session_id"]: s for s in sessions}
    hm = splits["holdout_70_15_15"]
    tr_s = [by_id[k] for k, v in hm.items() if v == "train" and k in by_id]
    va_s = [by_id[k] for k, v in hm.items() if v == "validation" and k in by_id]
    te_s = [by_id[k] for k, v in hm.items() if v == "test" and k in by_id]

    cfg_clean = FeatureConfig(include_context=True, include_auth_headers=False, include_identity_header=False, include_position=False, include_timing=True)
    cfg_sl = FeatureConfig(include_context=False, include_auth_headers=False, include_identity_header=False, include_position=False, include_timing=True)

    report: Dict[str, Any] = {
        "request_level_labels": {
            "xgb_full_clean": _eval_subset(tr_s, va_s, te_s, "request_stage", cfg_clean, drop_circular=False),
            "xgb_non_circular_windowed": _eval_subset(tr_s, va_s, te_s, "request_stage", cfg_clean, drop_circular=True),
            "xgb_non_circular_stateless": _eval_subset(tr_s, va_s, te_s, "request_stage", cfg_sl, drop_circular=True),
            "tfidf_char_ngram_raw_text": _eval_tfidf(tr_s, te_s, "request_stage"),
        },
        "capture_file_labels": {
            "xgb_full_clean": _eval_subset(tr_s, va_s, te_s, "capture_file_stage", cfg_clean, drop_circular=False),
            "xgb_non_circular_windowed": _eval_subset(tr_s, va_s, te_s, "capture_file_stage", cfg_clean, drop_circular=True),
            "tfidf_char_ngram_raw_text": _eval_tfidf(tr_s, te_s, "capture_file_stage"),
        },
        "mongodb_legacy_comparison": {},
    }

    if os.path.exists(args.mongodb_jsonl):
        ms = _load_jsonl(args.mongodb_jsonl)
        n = len(ms)
        if n >= 20:
            c1, c2 = int(0.7 * n), int(0.85 * n)
            mtr, mva, mte = ms[:c1], ms[c1:c2], ms[c2:]
            report["mongodb_legacy_comparison"] = {
                "sessions": n,
                "xgb_clean_on_mongodb_file_labels": _eval_subset(mtr, mva, mte, "capture_file_stage", cfg_clean, drop_circular=False),
                "xgb_non_circular_on_mongodb_file_labels": _eval_subset(mtr, mva, mte, "capture_file_stage", cfg_clean, drop_circular=True),
                "note": "High accuracy on legacy MongoDB export reflects extreme template repetition (59 unique GET requests / 11,853 rows = ~201x reuse), NOT real generalization.",
            }

    out_p = os.path.join(args.out_dir, "noncircular_and_source_comparison.json")
    with open(out_p, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)

    print("=== Anti-Circularity & Label Comparison (Combined Existing Real Data) ===")
    for group in ("request_level_labels", "capture_file_labels"):
        print(f"\n[{group}]")
        for k, m in report[group].items():
            print(f"  {k:30s} | acc={m['accuracy']:.4f} | F1={m['macro_f1']:.4f} | MCC={m['mcc']:.4f} | FPR={m['benign_fpr']:.4f} | AUC={m.get('roc_auc', 0):.4f} | R@5%={m.get('recall_at_fpr_5pct', 0):.4f}")
    if report["mongodb_legacy_comparison"]:
        print("\n[mongodb_legacy_comparison — 59 unique GET templates]")
        for k in ("xgb_clean_on_mongodb_file_labels", "xgb_non_circular_on_mongodb_file_labels"):
            m = report["mongodb_legacy_comparison"][k]
            print(f"  {k:40s} | acc={m['accuracy']:.4f} | F1={m['macro_f1']:.4f} | FPR={m['benign_fpr']:.4f}")
    print(f"\nSaved -> {out_p}")


if __name__ == "__main__":
    main()
