"""
Publication-grade evaluation metrics, calibration, low-FPR operating points,
k-of-m session alerting, forecasting baselines, and cluster-robust statistics.
"""

from __future__ import annotations

import math
import random
from typing import Any, Dict, List, Optional, Sequence, Tuple

import numpy as np
from scipy.optimize import minimize_scalar
from scipy.stats import binomtest
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    matthews_corrcoef,
    precision_recall_fscore_support,
    roc_auc_score,
    roc_curve,
)

STAGES = ["NORMAL", "RECON", "FUZZING", "INJECTION", "EXPLOITATION"]


def _safe_clip(p: np.ndarray) -> np.ndarray:
    return np.clip(p, 1e-7, 1.0 - 1e-7)


def compute_ece(probs: np.ndarray, y_true: np.ndarray, n_bins: int = 10) -> float:
    conf = np.max(probs, axis=1)
    pred = np.argmax(probs, axis=1)
    correct = (pred == y_true).astype(np.float64)
    bins = np.linspace(0.0, 1.0, n_bins + 1)
    ece = 0.0
    n = len(y_true)
    for b in range(n_bins):
        lo, hi = bins[b], bins[b + 1]
        sel = (conf > lo) & (conf <= hi) if b > 0 else (conf >= lo) & (conf <= hi)
        if sel.any():
            ece += (sel.sum() / n) * abs(correct[sel].mean() - conf[sel].mean())
    return float(ece)


def fit_temperature(probs_val: np.ndarray, y_val: np.ndarray) -> float:
    log_p = np.log(_safe_clip(probs_val))

    def nll(T: float) -> float:
        z = log_p / T
        z -= np.max(z, axis=1, keepdims=True)
        ez = np.exp(z)
        sp = ez / np.sum(ez, axis=1, keepdims=True)
        return float(-np.mean(np.log(_safe_clip(sp[np.arange(len(y_val)), y_val]))))

    res = minimize_scalar(nll, bounds=(0.25, 5.0), method="bounded")
    return float(res.x)


def apply_temperature(probs: np.ndarray, T: float) -> np.ndarray:
    z = np.log(_safe_clip(probs)) / T
    z -= np.max(z, axis=1, keepdims=True)
    ez = np.exp(z)
    return ez / np.sum(ez, axis=1, keepdims=True)


def recall_at_fpr(y_bin: np.ndarray, p_attack: np.ndarray, targets: Sequence[float] = (0.01, 0.05, 0.10)) -> Dict[str, float]:
    if len(set(y_bin.tolist())) < 2:
        return {f"recall_at_fpr_{int(t * 100)}pct": 0.0 for t in targets}
    fpr, tpr, _ = roc_curve(y_bin, p_attack)
    out: Dict[str, float] = {}
    for t in targets:
        valid = np.where(fpr <= t)[0]
        out[f"recall_at_fpr_{int(t * 100)}pct"] = round(float(tpr[valid[-1]]), 4) if len(valid) else 0.0
    return out


def compute_classification_metrics(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    probs: Optional[np.ndarray] = None,
    p_attack_override: Optional[np.ndarray] = None,
) -> Dict[str, Any]:
    k = 5
    acc = float(accuracy_score(y_true, y_pred))
    macro_f1 = float(f1_score(y_true, y_pred, labels=list(range(k)), average="macro", zero_division=0))
    mcc = float(matthews_corrcoef(y_true, y_pred))
    prec, rec, f1c, sup = precision_recall_fscore_support(y_true, y_pred, labels=list(range(k)), zero_division=0)
    benign_mask = y_true == 0
    benign_fpr = float((y_pred[benign_mask] > 0).mean()) if benign_mask.any() else 0.0
    atk_mask = y_true > 0
    binary_tpr = float((y_pred[atk_mask] > 0).mean()) if atk_mask.any() else 0.0

    out: Dict[str, Any] = {
        "n": int(len(y_true)),
        "accuracy": round(acc, 4),
        "macro_f1": round(macro_f1, 4),
        "mcc": round(mcc, 4),
        "benign_fpr": round(benign_fpr, 4),
        "binary_attack_tpr": round(binary_tpr, 4),
        "per_class": {
            STAGES[c]: {
                "precision": round(float(prec[c]), 4),
                "recall": round(float(rec[c]), 4),
                "f1": round(float(f1c[c]), 4),
                "support": int(sup[c]),
            }
            for c in range(k)
        },
        "confusion_matrix": confusion_matrix(y_true, y_pred, labels=list(range(k))).tolist(),
    }

    y_bin = (y_true > 0).astype(np.int32)
    if probs is not None:
        p_atk = p_attack_override if p_attack_override is not None else (1.0 - probs[:, 0])
        out["ece"] = round(compute_ece(probs, y_true), 4)
        out["nll"] = round(float(-np.mean(np.log(_safe_clip(probs[np.arange(len(y_true)), y_true])))), 4)
    else:
        p_atk = p_attack_override

    if p_atk is not None and len(set(y_bin.tolist())) == 2:
        out["roc_auc"] = round(float(roc_auc_score(y_bin, p_atk)), 4)
        out["pr_auc"] = round(float(average_precision_score(y_bin, p_atk)), 4)
        out.update(recall_at_fpr(y_bin, p_atk))
    return out


def compute_session_alert_metrics(
    session_y_true: List[np.ndarray],
    session_y_pred: List[np.ndarray],
    min_stage: int = 2,
    k_of_m: Tuple[int, int] = (2, 5),
) -> Dict[str, Any]:
    """
    Evaluate session-level alerting under both:
      - single_request rule (legacy v2 rule: >= 1 request >= min_stage)
      - persistence k-of-m rule (alert only when >= k of last m requests >= min_stage)
    """
    k_req, m_win = k_of_m
    atk_total = ben_total = 0
    atk_single = ben_single = 0
    atk_persist = ben_persist = 0

    for yt, yp in zip(session_y_true, session_y_pred):
        is_atk = int(np.max(yt)) > 0
        flags = (yp >= min_stage).astype(np.int32)
        trig_single = bool(flags.any())
        trig_persist = False
        for t in range(len(flags)):
            win = flags[max(0, t - m_win + 1):t + 1]
            if int(win.sum()) >= k_req:
                trig_persist = True
                break
        if is_atk:
            atk_total += 1
            atk_single += int(trig_single)
            atk_persist += int(trig_persist)
        else:
            ben_total += 1
            ben_single += int(trig_single)
            ben_persist += int(trig_persist)

    return {
        "min_stage": min_stage,
        "k_of_m": list(k_of_m),
        "attack_sessions": atk_total,
        "benign_sessions": ben_total,
        "single_req_catch_rate": round(atk_single / atk_total, 4) if atk_total else 0.0,
        "single_req_benign_far": round(ben_single / ben_total, 4) if ben_total else 0.0,
        "persist_catch_rate": round(atk_persist / atk_total, 4) if atk_total else 0.0,
        "persist_benign_far": round(ben_persist / ben_total, 4) if ben_total else 0.0,
    }


def session_cluster_bootstrap_diff(
    session_y_true: List[np.ndarray],
    session_pred_a: List[np.ndarray],
    session_pred_b: List[np.ndarray],
    n_boot: int = 1000,
    seed: int = 42,
) -> Dict[str, Any]:
    """Paired session-clustered bootstrap for accuracy difference (A - B)."""
    n_s = len(session_y_true)
    if n_s == 0:
        return {}
    correct_a = np.array([float((pa == yt).sum()) for yt, pa in zip(session_y_true, session_pred_a)])
    correct_b = np.array([float((pb == yt).sum()) for yt, pb in zip(session_y_true, session_pred_b)])
    lengths = np.array([float(len(yt)) for yt in session_y_true])
    obs_diff = float((correct_a.sum() - correct_b.sum()) / lengths.sum())

    rng = np.random.default_rng(seed)
    diffs = np.empty(n_boot, dtype=np.float64)
    for b in range(n_boot):
        idx = rng.integers(0, n_s, size=n_s)
        diffs[b] = (correct_a[idx].sum() - correct_b[idx].sum()) / lengths[idx].sum()
    lo, hi = np.quantile(diffs, [0.025, 0.975])
    # Two-sided bootstrap p-value around 0
    p_val = float(2.0 * min((diffs <= 0).mean(), (diffs >= 0).mean()))
    return {
        "diff_acc_a_minus_b": round(obs_diff, 4),
        "ci95": [round(float(lo), 4), round(float(hi), 4)],
        "p_value": round(min(1.0, p_val), 4),
    }


def evaluate_next_distinct_stage(
    session_y_true: List[np.ndarray],
    session_y_pred_cur: List[np.ndarray],
    session_p_next_model: Optional[List[np.ndarray]],
    train_y_seqs: List[np.ndarray],
) -> Dict[str, Any]:
    """Evaluate Task B (next DISTINCT stage at real phase transitions) vs strong baselines."""
    k = 5
    trans = np.ones((k, k), dtype=np.float64)  # add-one smoothing
    for seq in train_y_seqs:
        for t in range(len(seq) - 1):
            if seq[t + 1] != seq[t]:
                trans[int(seq[t]), int(seq[t + 1])] += 1.0
    np.fill_diagonal(trans, 0.0)
    row_sums = trans.sum(axis=1, keepdims=True)
    N_mat = np.divide(trans, np.where(row_sums == 0, 1.0, row_sums))
    global_next_counts = trans.sum(axis=0)
    global_top1 = int(np.argmax(global_next_counts))

    n_ev = 0
    c_uniform = c_global = c_naive = c_emp_pred = c_oracle = c_model = 0
    b_only = m_only = 0
    for s_idx, (yt, yp) in enumerate(zip(session_y_true, session_y_pred_cur)):
        pn_seq = session_p_next_model[s_idx] if session_p_next_model is not None else None
        for t in range(len(yt) - 1):
            if yt[t + 1] == yt[t]:
                continue
            target = int(yt[t + 1])
            n_ev += 1
            c_uniform += 1 if (target != int(yt[t])) else 0
            c_global += int(global_top1 == target)
            c_naive += int(min(int(yp[t]) + 1, k - 1) == target)
            emp_p = int(np.argmax(N_mat[int(yp[t])]))
            c_emp_pred += int(emp_p == target)
            oracle_p = int(np.argmax(N_mat[int(yt[t])]))
            c_oracle += int(oracle_p == target)
            if pn_seq is not None:
                mp = np.array(pn_seq[t], copy=True)
                mp[int(yp[t])] = -1.0  # enforce next DISTINCT stage
                m_top1 = int(np.argmax(mp))
                ok_m = m_top1 == target
                ok_b = emp_p == target
                c_model += int(ok_m)
                if ok_m and not ok_b:
                    m_only += 1
                elif ok_b and not ok_m:
                    b_only += 1

    if n_ev == 0:
        return {"n_transitions": 0}
    res: Dict[str, Any] = {
        "n_transitions": n_ev,
        "uniform_random_top1": 0.25,
        "global_most_common_top1": round(c_global / n_ev, 4),
        "naive_plus_one_top1": round(c_naive / n_ev, 4),
        "empirical_prior_pred_stage_top1": round(c_emp_pred / n_ev, 4),
        "empirical_prior_oracle_top1": round(c_oracle / n_ev, 4),
    }
    if session_p_next_model is not None:
        mcnemar_p = float(binomtest(m_only, m_only + b_only, 0.5).pvalue) if (m_only + b_only) > 0 else 1.0
        res["multitask_model_top1"] = round(c_model / n_ev, 4)
        res["mcnemar_vs_empirical_pred"] = {
            "model_only_correct": m_only,
            "baseline_only_correct": b_only,
            "exact_p": round(mcnemar_p, 4),
        }
    return res
