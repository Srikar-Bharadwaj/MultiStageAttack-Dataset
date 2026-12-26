"""Genuine 46-feature online latency benchmark + holdout false-positive error analysis.

Uses the exact holdout split (103 train / 23 val / 25 test, n = 749) from
data_combined/all_sessions.jsonl and data_combined/splits_v3.json, matching
run_experiment.py seed=42 and FeatureConfig defaults verbatim.
"""
from __future__ import annotations

import json
import pathlib
import time
from collections import Counter
from typing import Any, Dict, List

import numpy as np

from .evaluate_v3 import STAGES, compute_classification_metrics
from .features_v3 import FeatureConfig, SessionFeatureExtractorV3, extract_session_matrix
from .models_v3 import fit_hierarchical_low_fpr, fit_xgboost, predict_hierarchical_low_fpr, predict_xgb_proba

BASE = pathlib.Path(__file__).resolve().parent.parent


def _load_jsonl(path: pathlib.Path) -> List[Dict[str, Any]]:
    return [json.loads(ln) for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]


def _prepare(sessions: List[Dict[str, Any]], cfg: FeatureConfig):
    sX = [np.asarray(extract_session_matrix(s, cfg), dtype=np.float32) for s in sessions]
    sy = [np.asarray([int(r["request_stage"]) for r in s["requests"]], dtype=np.int32) for s in sessions]
    return sX, sy, np.vstack(sX), np.concatenate(sy)


def _endpoint_bucket(path: str) -> str:
    lp = (path or "/").lower()
    if "/rest/admin" in lp or "/admin" in lp or "administration" in lp:
        return "admin_or_config"
    if any(k in lp for k in ("/login", "/logout", "/authenticate", "/token", "/api/users")):
        return "auth_or_users"
    if "search" in lp:
        return "search"
    if "/basket" in lp or "/api/quantity" in lp or "/api/cards" in lp or "/api/address" in lp:
        return "commerce_state"
    if "/products" in lp or "/reviews" in lp:
        return "catalog_or_reviews"
    if any(lp.endswith(ext) for ext in (".js", ".css", ".png", ".jpg", ".svg", ".ico", ".woff2", ".json")):
        return "static_or_i18n"
    if "/socket.io" in lp:
        return "socket_polling"
    return "other_api_or_page"


def _k_of_m_session_stats(sy_list: List[np.ndarray], sp_list: List[np.ndarray], k: int, m: int, min_stage: int = 2) -> Dict[str, Any]:
    ben_tot = ben_fp = atk_tot = atk_tp = 0
    for yt, yp in zip(sy_list, sp_list):
        is_atk_session = bool(np.any(yt > 0))
        flags = (yp >= min_stage).astype(int)
        triggered = False
        if k == 1:
            triggered = bool(flags.any())
        else:
            for i in range(len(flags)):
                win = flags[max(0, i - m + 1):i + 1]
                if int(win.sum()) >= k:
                    triggered = True
                    break
        if is_atk_session:
            atk_tot += 1
            if triggered:
                atk_tp += 1
        else:
            ben_tot += 1
            if triggered:
                ben_fp += 1
    return {
        "k": k,
        "m": m,
        "benign_sessions": ben_tot,
        "benign_false_alarms": ben_fp,
        "benign_session_far": round(ben_fp / ben_tot, 4) if ben_tot else 0.0,
        "attack_sessions": atk_tot,
        "attack_detected": atk_tp,
        "attack_session_tpr": round(atk_tp / atk_tot, 4) if atk_tot else 0.0,
    }


def _pct_summary(ms_vals: List[float]) -> Dict[str, float]:
    a = np.asarray(ms_vals, dtype=np.float64)
    return {
        "mean_ms": round(float(a.mean()), 4),
        "median_ms": round(float(np.median(a)), 4),
        "p95_ms": round(float(np.percentile(a, 95)), 4),
        "p99_ms": round(float(np.percentile(a, 99)), 4),
        "throughput_req_per_s": round(float(1000.0 / a.mean()), 1) if a.mean() > 0 else 0.0,
    }


def main() -> None:
    data_dir = BASE / "data_combined"
    out_dir = BASE / "results_combined"
    sessions = _load_jsonl(data_dir / "all_sessions.jsonl")
    splits = json.loads((data_dir / "splits_v3.json").read_text(encoding="utf-8"))
    ho = splits["holdout_70_15_15"]
    sess_by_id = {s["session_id"]: s for s in sessions}

    # Match run_experiment.py line 280 exact session ordering!
    tr_s = [sess_by_id[sid] for sid, sp in ho.items() if sp == "train" and sid in sess_by_id]
    va_s = [sess_by_id[sid] for sid, sp in ho.items() if sp == "validation" and sid in sess_by_id]
    te_s = [sess_by_id[sid] for sid, sp in ho.items() if sp == "test" and sid in sess_by_id]

    cfg_clean = FeatureConfig(include_context=True)
    cfg_sl = FeatureConfig(include_context=False)

    _, _, Xtr_sl, y_tr = _prepare(tr_s, cfg_sl)
    _, _, Xva_sl, y_va = _prepare(va_s, cfg_sl)
    _, sy_te, Xte_sl, y_te = _prepare(te_s, cfg_sl)

    _, _, Xtr_w, _ = _prepare(tr_s, cfg_clean)
    _, _, Xva_w, _ = _prepare(va_s, cfg_clean)
    _, _, Xte_w, _ = _prepare(te_s, cfg_clean)

    # Fit exact holdout models (seed=42 matches run_experiment.py default)
    m_xgb_sl = fit_xgboost(Xtr_sl, y_tr, Xva_sl, y_va, seed=42)
    m_xgb_w = fit_xgboost(Xtr_w, y_tr, Xva_w, y_va, seed=42)
    hier = fit_hierarchical_low_fpr(Xtr_w, y_tr, Xva_w, y_va, target_fpr=0.05, seed=42)

    # Strict exact reproduction vs Table 2 / experiment_report_v3.json
    p_w = predict_xgb_proba(m_xgb_w, Xte_w)
    yp_w = np.argmax(p_w, axis=1)
    yp_h, p_atk_h, p5_h = predict_hierarchical_low_fpr(hier, Xte_w)
    m_w_check = compute_classification_metrics(y_te, yp_w, p_w)
    m_h_check = compute_classification_metrics(y_te, yp_h, p5_h, p_attack_override=p_atk_h)
    print(f"Verify T2_windowed_XGB acc={m_w_check['accuracy']} fpr={m_w_check['benign_fpr']}")
    print(f"Verify T4_hierarchical_lowFPR acc={m_h_check['accuracy']} fpr={m_h_check['benign_fpr']} thr={hier['threshold']:.4f}")
    assert m_w_check["accuracy"] == 0.9398 and m_w_check["benign_fpr"] == 0.0767
    assert m_h_check["accuracy"] == 0.9474 and m_h_check["benign_fpr"] == 0.0497

    # --- 1. Genuine single-request CPU latency benchmark (5 warm passes x 749 reqs) ---
    # Warm up
    _ext = SessionFeatureExtractorV3(cfg_clean)
    for r in te_s[0]["requests"][:5]:
        xv = np.asarray([_ext.extract(r)], dtype=np.float32)
        _ = m_xgb_w.predict_proba(xv)
        _ = predict_hierarchical_low_fpr(hier, xv)

    lat_feat: List[float] = []
    lat_t2_total: List[float] = []
    lat_t4_total: List[float] = []
    passes = 5
    for _ in range(passes):
        for s in te_s:
            ext = SessionFeatureExtractorV3(cfg_clean)
            for r in s["requests"]:
                t0 = time.perf_counter()
                v = ext.extract(r)
                t1 = time.perf_counter()
                x = np.asarray([v], dtype=np.float32)
                _ = m_xgb_w.predict_proba(x)
                t2 = time.perf_counter()
                lat_feat.append((t1 - t0) * 1000.0)
                lat_t2_total.append((t2 - t0) * 1000.0)

        for s in te_s:
            ext = SessionFeatureExtractorV3(cfg_clean)
            for r in s["requests"]:
                t0 = time.perf_counter()
                x = np.asarray([ext.extract(r)], dtype=np.float32)
                _ = predict_hierarchical_low_fpr(hier, x)
                t2 = time.perf_counter()
                lat_t4_total.append((t2 - t0) * 1000.0)

    latency_report = {
        "n_requests_per_pass": int(len(y_te)),
        "passes": passes,
        "total_timed_calls": int(len(lat_t2_total)),
        "feature_count": len(cfg_clean.feature_names()),
        "hardware_note": "Single-threaded CPU-only Python inference (excluding TLS/proxy I/O)",
        "extract_46_features_only": _pct_summary(lat_feat),
        "extract_plus_T2_windowed_XGB": _pct_summary(lat_t2_total),
        "extract_plus_T4_hierarchical_lowFPR": _pct_summary(lat_t4_total),
    }

    # --- 2. Root-cause false-positive error analysis (holdout test, benign rows) ---
    flat_reqs = []
    sp_w, sp_h = [], []
    pos = 0
    for s in te_s:
        n = len(s["requests"])
        is_ben_session = all(int(r["request_stage"]) == 0 for r in s["requests"])
        for i, r in enumerate(s["requests"]):
            prev_stage = int(s["requests"][i - 1]["request_stage"]) if i > 0 else -1
            flat_reqs.append({
                "session_id": s["session_id"],
                "session_type": "benign_only" if is_ben_session else "attack_session_background",
                "source": s.get("tool_profile", "unknown"),
                "method": r.get("method", "GET"),
                "path": r.get("path", "/"),
                "query": r.get("query", ""),
                "status": int(r.get("status", 0) or 0),
                "prev_true_stage": prev_stage,
                "bucket": _endpoint_bucket(r.get("path", "/")),
                "true_stage": int(r["request_stage"]),
            })
        sp_w.append(yp_w[pos:pos + n])
        sp_h.append(yp_h[pos:pos + n])
        pos += n

    def analyze_fps(yp: np.ndarray) -> Dict[str, Any]:
        fps = []
        ben_total = 0
        ben_only_total = 0
        bg_total = 0
        ben_only_fp = 0
        bg_fp = 0
        for meta, pred in zip(flat_reqs, yp):
            if meta["true_stage"] != 0:
                continue
            ben_total += 1
            if meta["session_type"] == "benign_only":
                ben_only_total += 1
            else:
                bg_total += 1
            if int(pred) > 0:
                fps.append((meta, STAGES[int(pred)]))
                if meta["session_type"] == "benign_only":
                    ben_only_fp += 1
                else:
                    bg_fp += 1

        by_pred = Counter(p for _, p in fps)
        by_bucket = Counter(m["bucket"] for m, _ in fps)
        by_status = Counter(f"{m['status'] // 100}xx" for m, _ in fps)
        by_path = Counter(f"{m['method']} {m['path']}" for m, _ in fps)
        by_prev_atk = sum(1 for m, _ in fps if m["prev_true_stage"] > 0)
        by_source = Counter(m["source"] for m, _ in fps)

        return {
            "total_benign_test": ben_total,
            "total_fp": len(fps),
            "fpr": round(len(fps) / ben_total, 4) if ben_total else 0.0,
            "benign_only_session_reqs": ben_only_total,
            "benign_only_session_fp": ben_only_fp,
            "benign_only_fpr": round(ben_only_fp / ben_only_total, 4) if ben_only_total else 0.0,
            "attack_session_bg_reqs": bg_total,
            "attack_session_bg_fp": bg_fp,
            "attack_session_bg_fpr": round(bg_fp / bg_total, 4) if bg_total else 0.0,
            "fp_immediately_after_attack_req": by_prev_atk,
            "fp_by_predicted_stage": dict(by_pred.most_common()),
            "fp_by_endpoint_bucket": dict(by_bucket.most_common()),
            "fp_by_status_class": dict(by_status.most_common()),
            "fp_by_source": dict(by_source.most_common()),
            "top_10_fp_endpoints": [[ep, c] for ep, c in by_path.most_common(10)],
        }

    # --- 3. Holdout k-of-m session-alert sweep (m=5, k=1,2,3) ---
    kom_t2 = [_k_of_m_session_stats(sy_te, sp_w, k=k, m=5, min_stage=2) for k in (1, 2, 3)]
    kom_t4 = [_k_of_m_session_stats(sy_te, sp_h, k=k, m=5, min_stage=2) for k in (1, 2, 3)]

    report = {
        "holdout_check": {
            "T2_windowed_XGB": {"accuracy": m_w_check["accuracy"], "benign_fpr": m_w_check["benign_fpr"]},
            "T4_hierarchical_lowFPR": {"accuracy": m_h_check["accuracy"], "benign_fpr": m_h_check["benign_fpr"], "gate_threshold": round(hier["threshold"], 4)},
        },
        "online_latency_46_features": latency_report,
        "fp_error_analysis": {
            "T2_windowed_XGB": analyze_fps(yp_w),
            "T4_hierarchical_lowFPR": analyze_fps(yp_h),
        },
        "k_of_m_sweep_m5_severity_ge_warning": {
            "T2_windowed_XGB": kom_t2,
            "T4_hierarchical_lowFPR": kom_t4,
        },
    }

    (out_dir / "latency_and_error_analysis.json").write_text(json.dumps(report, indent=2), encoding="utf-8")

    # Compact markdown summary
    t2f = report["fp_error_analysis"]["T2_windowed_XGB"]
    t4f = report["fp_error_analysis"]["T4_hierarchical_lowFPR"]
    lf = latency_report["extract_46_features_only"]
    l2 = latency_report["extract_plus_T2_windowed_XGB"]
    l4 = latency_report["extract_plus_T4_hierarchical_lowFPR"]
    md = f"""# Real 46-Feature Online Latency & False-Positive Error Analysis

> Auto-generated from the exact held-out split (`n = {len(y_te)}`, {len(te_s)} sessions) with zero fabricated samples.

## 1. Single-Threaded Online CPU Latency (5 Passes × {len(y_te)} Requests = {latency_report['total_timed_calls']:,} Timed Calls)

| Pipeline Stage | Median (ms/req) | Mean (ms/req) | p95 (ms/req) | p99 (ms/req) | Throughput (req/s) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Feature extraction only (46 causal features) | {lf['median_ms']:.4f} | {lf['mean_ms']:.4f} | {lf['p95_ms']:.4f} | {lf['p99_ms']:.4f} | {lf['throughput_req_per_s']:,.1f} |
| Extract 46 + `T2_windowed_XGB` | {l2['median_ms']:.4f} | {l2['mean_ms']:.4f} | {l2['p95_ms']:.4f} | {l2['p99_ms']:.4f} | {l2['throughput_req_per_s']:,.1f} |
| Extract 46 + `T4_hierarchical_lowFPR` | {l4['median_ms']:.4f} | {l4['mean_ms']:.4f} | {l4['p95_ms']:.4f} | {l4['p99_ms']:.4f} | {l4['throughput_req_per_s']:,.1f} |

*(Excludes TLS termination and reverse-proxy network I/O.)*

## 2. Benign False-Positive Root-Cause Breakdown (Holdout, `n_benign = {t2f['total_benign_test']}`)

| Metric | `T2_windowed_XGB` | `T4_hierarchical_lowFPR` |
| :--- | :---: | :---: |
| Total benign FPs (FPR) | {t2f['total_fp']} ({t2f['fpr']*100:.2f}%) | {t4f['total_fp']} ({t4f['fpr']*100:.2f}%) |
| Inside **benign-only** sessions ({t2f['benign_only_session_reqs']} reqs) | {t2f['benign_only_session_fp']} ({t2f['benign_only_fpr']*100:.2f}%) | {t4f['benign_only_session_fp']} ({t4f['benign_only_fpr']*100:.2f}%) |
| Background normal inside **attack** sessions ({t2f['attack_session_bg_reqs']} reqs) | {t2f['attack_session_bg_fp']} ({t2f['attack_session_bg_fpr']*100:.2f}%) | {t4f['attack_session_bg_fp']} ({t4f['attack_session_bg_fpr']*100:.2f}%) |
| FPs immediately following an attack request | {t2f['fp_immediately_after_attack_req']} | {t4f['fp_immediately_after_attack_req']} |
| By predicted stage | `{t2f['fp_by_predicted_stage']}` | `{t4f['fp_by_predicted_stage']}` |
| By endpoint bucket | `{t2f['fp_by_endpoint_bucket']}` | `{t4f['fp_by_endpoint_bucket']}` |
| By HTTP status class | `{t2f['fp_by_status_class']}` | `{t4f['fp_by_status_class']}` |
| By capture source | `{t2f['fp_by_source']}` | `{t4f['fp_by_source']}` |

### Top FP Endpoints (`T4_hierarchical_lowFPR`)
"""
    for ep, cnt in t4f["top_10_fp_endpoints"]:
        md += f"- `{ep}`: **{cnt}** FPs\n"
    md += "\n### Top FP Endpoints (`T2_windowed_XGB`)\n"
    for ep, cnt in t2f["top_10_fp_endpoints"]:
        md += f"- `{ep}`: **{cnt}** FPs\n"

    md += "\n## 3. Session-Level `k-of-5` Persistence Alerting Sweep (Severity ≥ WARNING, {atk_n} Attack / {ben_n} Benign-Only Sessions)\n\n".format(
        atk_n=kom_t2[0]["attack_sessions"], ben_n=kom_t2[0]["benign_sessions"]
    )
    md += "| Model | Rule | Benign Session FAR | Attack Session TPR |\n| :--- | :---: | :---: | :---: |\n"
    for name, rows in [("T2_windowed_XGB", kom_t2), ("T4_hierarchical_lowFPR", kom_t4)]:
        for r in rows:
            md += f"| `{name}` | `k={r['k']}` of `{r['m']}` | {r['benign_false_alarms']}/{r['benign_sessions']} ({r['benign_session_far']*100:.1f}%) | {r['attack_detected']}/{r['attack_sessions']} ({r['attack_session_tpr']*100:.1f}%) |\n"

    (out_dir / "ERROR_ANALYSIS_SUMMARY.md").write_text(md, encoding="utf-8")
    print("Saved ->", out_dir / "latency_and_error_analysis.json")
    print("Saved ->", out_dir / "ERROR_ANALYSIS_SUMMARY.md")


if __name__ == "__main__":
    main()
