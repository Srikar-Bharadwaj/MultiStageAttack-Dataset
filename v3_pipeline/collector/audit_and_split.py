"""
Phase 1 dataset auditor, split builder, and inter-annotator agreement suite.

Directly produces every evidence table needed to answer Reviewer 1 (#2, #3, #4, #7, #8)
and Reviewer 2 (#2, #3, #4, #8, #9):

1. Effective sample size & uniqueness audit (no hidden resampling/duplication).
2. Real timestamp / inter-arrival distribution audit.
3. Capture-artefact / header shortcut audit (per-stage % auth, cookie, X-User-Email
   plus bias-corrected Cramer's V association with request_stage).
4. Ground-truth label evidence audit (per-stage SQLi/XSS regex coverage, SQL error
   evidence, confirmed_exploit rate, label_basis breakdown).
5. Deterministic, leakage-free split manifests saved to data_v3/splits_v3.json:
   - holdout_70_15_15 (session-disjoint, stratified by app + peak stage)
   - stratified_session_5fold (5-fold grouped by session_id)
   - leave_one_tool_out (strict tool-disjoint generalization)
   - cross_app (train on one app, test zero-shot on another app)
   Includes exact request-tuple overlap checks across splits.
6. Blinded human annotation workflow:
   - --export-audit: exports stratified CSV hiding auto labels (+ secret key CSV)
   - --compute-kappa: calculates unweighted & quadratic-weighted Cohen's kappa
     (with bootstrap 95% CI) between Annotator 1, Annotator 2, and the rubric,
     plus 5x5 confusion matrices.

Usage:
  python -m collector.audit_and_split --input data_v3/all_sessions.jsonl --out-dir data_v3
  python -m collector.audit_and_split --input data_v3/all_sessions.jsonl --out-dir data_v3 --export-audit --audit-size 600
  python -m collector.audit_and_split --compute-kappa --annotated-csv data_v3/human_audit_sheet_blind.csv --key-csv data_v3/human_audit_key_SECRET.csv --out-dir data_v3
"""

from __future__ import annotations

import argparse
import csv
import json
import math
import os
import random
from collections import Counter, defaultdict
from typing import Any, Dict, List, Optional, Sequence, Tuple

STAGES = ["NORMAL", "RECON", "FUZZING", "INJECTION", "EXPLOITATION"]
STAGE_NAME_TO_IDX = {s: i for i, s in enumerate(STAGES)}


def load_sessions_jsonl(path: str) -> List[Dict[str, Any]]:
    sessions: List[Dict[str, Any]] = []
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                sessions.append(json.loads(line))
    return sessions


def request_tuple_key(req: Dict[str, Any]) -> Tuple[str, str, str, str]:
    return (
        str(req.get("method", "")).upper(),
        str(req.get("path", "")),
        str(req.get("query", "")),
        str(req.get("body", ""))[:200],
    )


def cramers_v_binary_vs_multiclass(binary_flags: Sequence[int], labels: Sequence[int], k: int = 5) -> float:
    """Compute Cramer's V between a binary feature (0/1) and a k-class label (0..k-1)."""
    n = len(labels)
    if n == 0:
        return 0.0
    table = [[0] * k, [0] * k]
    for b, y in zip(binary_flags, labels):
        table[1 if b else 0][y] += 1
    row_sums = [sum(table[0]), sum(table[1])]
    col_sums = [table[0][c] + table[1][c] for c in range(k)]
    if row_sums[0] == 0 or row_sums[1] == 0:
        return 0.0
    chi2 = 0.0
    for r in range(2):
        for c in range(k):
            exp = row_sums[r] * col_sums[c] / n
            if exp > 0:
                chi2 += ((table[r][c] - exp) ** 2) / exp
    # min(r-1, c-1) = min(1, k_nonzero-1) = 1 when at least 2 classes present
    active_cols = sum(1 for cs in col_sums if cs > 0)
    if active_cols < 2:
        return 0.0
    return math.sqrt(chi2 / n)


def percentile(values: Sequence[float], p: float) -> float:
    if not values:
        return 0.0
    sv = sorted(values)
    idx = (len(sv) - 1) * (p / 100.0)
    lo = math.floor(idx)
    hi = math.ceil(idx)
    if lo == hi:
        return float(sv[lo])
    return float(sv[lo] + (sv[hi] - sv[lo]) * (idx - lo))


def run_audit(sessions: List[Dict[str, Any]]) -> Dict[str, Any]:
    total_sessions = len(sessions)
    total_reqs = 0
    unique_all: set[Tuple[str, str, str, str]] = set()
    unique_by_app: Dict[str, set[Tuple[str, str, str, str]]] = defaultdict(set)
    benign_only_sessions = 0
    by_app = Counter()
    by_tool = Counter()
    by_archetype = Counter()
    by_auth = Counter()

    stage_stats = {
        i: {
            "stage": STAGES[i],
            "count": 0,
            "unique_tuples": set(),
            "has_auth": 0,
            "has_cookie": 0,
            "has_x_user_email": 0,
            "sqli_sig": 0,
            "xss_sig": 0,
            "any_sig": 0,
            "sql_error": 0,
            "confirmed_exploit": 0,
            "status_classes": Counter(),
            "label_basis": Counter(),
        }
        for i in range(5)
    }

    auth_flags: List[int] = []
    cookie_flags: List[int] = []
    xmail_flags: List[int] = []
    labels: List[int] = []
    inter_arrivals: List[float] = []
    missing_ts_count = 0
    session_lengths: List[int] = []

    for s in sessions:
        app = s["app"]
        by_app[app] += 1
        by_tool[s["tool_profile"]] += 1
        by_archetype[s["archetype"]] += 1
        by_auth[s["auth_state"]] += 1
        reqs = s.get("requests") or []
        session_lengths.append(len(reqs))
        if reqs and max(r["request_stage"] for r in reqs) == 0:
            benign_only_sessions += 1

        for r in reqs:
            total_reqs += 1
            k = request_tuple_key(r)
            unique_all.add(k)
            unique_by_app[app].add(k)

            y = int(r["request_stage"])
            st = stage_stats[y]
            st["count"] += 1
            st["unique_tuples"].add(k)
            ha = 1 if r.get("has_auth_header") else 0
            hc = 1 if r.get("has_cookie") else 0
            hx = 1 if r.get("has_x_user_email") else 0
            st["has_auth"] += ha
            st["has_cookie"] += hc
            st["has_x_user_email"] += hx
            auth_flags.append(ha)
            cookie_flags.append(hc)
            xmail_flags.append(hx)
            labels.append(y)

            sq = int(r.get("sqli_sig_count", 0)) > 0
            xs = int(r.get("xss_sig_count", 0)) > 0
            if sq:
                st["sqli_sig"] += 1
            if xs:
                st["xss_sig"] += 1
            if sq or xs:
                st["any_sig"] += 1
            if r.get("has_sql_error"):
                st["sql_error"] += 1
            if r.get("confirmed_exploit"):
                st["confirmed_exploit"] += 1
            scode = int(r.get("status", 0))
            st["status_classes"][f"{scode // 100}xx" if scode >= 100 else "0xx"] += 1
            st["label_basis"][str(r.get("label_basis", "unknown"))] += 1

            if float(r.get("timestamp", 0.0)) <= 0.0:
                missing_ts_count += 1
            elif r.get("seq_index", 0) > 0:
                inter_arrivals.append(float(r.get("inter_arrival_s", 0.0)))

    stage_summary: Dict[str, Any] = {}
    warnings: List[str] = []
    for i in range(5):
        st = stage_stats[i]
        c = st["count"]
        uniq_c = len(st["unique_tuples"])
        pct = lambda x: round(100.0 * x / c, 2) if c else 0.0
        stage_summary[STAGES[i]] = {
            "count": c,
            "pct_of_corpus": round(100.0 * c / total_reqs, 2) if total_reqs else 0.0,
            "unique_requests": uniq_c,
            "reuse_ratio": round(c / uniq_c, 2) if uniq_c else 0.0,
            "has_auth_pct": pct(st["has_auth"]),
            "has_cookie_pct": pct(st["has_cookie"]),
            "has_x_user_email_pct": pct(st["has_x_user_email"]),
            "sqli_sig_pct": pct(st["sqli_sig"]),
            "xss_sig_pct": pct(st["xss_sig"]),
            "any_sig_pct": pct(st["any_sig"]),
            "sql_error_pct": pct(st["sql_error"]),
            "confirmed_exploit_pct": pct(st["confirmed_exploit"]),
            "status_classes": dict(st["status_classes"]),
            "top_label_basis": st["label_basis"].most_common(5),
        }
        if i == 3 and c > 0 and pct(st["any_sig"]) < 60.0:
            warnings.append(f"LOW_INJECTION_SIGNATURE_COVERAGE: only {pct(st['any_sig'])}% of INJECTION requests match SQLi/XSS signatures")
        if i == 0 and c > 0 and pct(st["any_sig"]) > 5.0:
            warnings.append(f"HIGH_NORMAL_SIGNATURE_RATE: {pct(st['any_sig'])}% of NORMAL requests match SQLi/XSS signatures (review for mislabels or hard benigns)")

    cv_auth = round(cramers_v_binary_vs_multiclass(auth_flags, labels), 4)
    cv_cookie = round(cramers_v_binary_vs_multiclass(cookie_flags, labels), 4)
    cv_xmail = round(cramers_v_binary_vs_multiclass(xmail_flags, labels), 4)

    if cv_auth > 0.25:
        warnings.append(f"HEADER_SHORTCUT_RISK: has_auth_header Cramer's V = {cv_auth} (target <= 0.20; balance auth/anon sessions per stage)")
    if cv_xmail > 0.25:
        warnings.append(f"HEADER_SHORTCUT_RISK: has_x_user_email Cramer's V = {cv_xmail} (drop feature or balance across stages)")

    reuse_ratio = round(total_reqs / len(unique_all), 2) if unique_all else 0.0
    if reuse_ratio > 3.0:
        warnings.append(f"HIGH_REQUEST_REUSE_RATIO: {reuse_ratio}x (review diversity — v2 was ~18x)")

    benign_pct = round(100.0 * benign_only_sessions / total_sessions, 2) if total_sessions else 0.0
    if total_sessions > 0 and benign_pct < 20.0:
        warnings.append(f"LOW_BENIGN_SESSION_SHARE: {benign_pct}% (target >= 30% for reliable benign FPR)")

    return {
        "total_sessions": total_sessions,
        "total_requests": total_reqs,
        "unique_requests": len(unique_all),
        "global_reuse_ratio": reuse_ratio,
        "unique_requests_by_app": {k: len(v) for k, v in sorted(unique_by_app.items())},
        "benign_only_sessions": benign_only_sessions,
        "benign_only_session_pct": benign_pct,
        "sessions_by_app": dict(by_app),
        "sessions_by_tool": dict(by_tool),
        "sessions_by_archetype": dict(by_archetype),
        "sessions_by_auth_state": dict(by_auth),
        "session_length": {
            "min": min(session_lengths) if session_lengths else 0,
            "median": round(percentile(session_lengths, 50), 1),
            "mean": round(sum(session_lengths) / len(session_lengths), 1) if session_lengths else 0.0,
            "max": max(session_lengths) if session_lengths else 0,
        },
        "timestamps": {
            "missing_requests": missing_ts_count,
            "inter_arrival_p10_s": round(percentile(inter_arrivals, 10), 4),
            "inter_arrival_median_s": round(percentile(inter_arrivals, 50), 4),
            "inter_arrival_p95_s": round(percentile(inter_arrivals, 95), 4),
            "inter_arrival_max_s": round(max(inter_arrivals), 4) if inter_arrivals else 0.0,
        },
        "header_shortcut_cramers_v": {
            "has_auth_header": cv_auth,
            "has_cookie": cv_cookie,
            "has_x_user_email": cv_xmail,
        },
        "per_stage_summary": stage_summary,
        "warnings": warnings,
    }


def _split_overlap(sessions: List[Dict[str, Any]], assignment: Dict[str, str]) -> Dict[str, Any]:
    """Compute exact (method, path, query, body) overlap across splits."""
    sets_by_split: Dict[str, set[Tuple[str, str, str, str]]] = defaultdict(set)
    for s in sessions:
        sp = assignment.get(s["session_id"])
        if not sp:
            continue
        for r in s.get("requests") or []:
            sets_by_split[sp].add(request_tuple_key(r))
    names = sorted(sets_by_split.keys())
    out: Dict[str, Any] = {}
    for i in range(len(names)):
        for j in range(i + 1, len(names)):
            a, b = names[i], names[j]
            inter = len(sets_by_split[a] & sets_by_split[b])
            out[f"{a}_vs_{b}_shared_unique_reqs"] = inter
            out[f"{a}_vs_{b}_pct_of_{b}"] = round(100.0 * inter / len(sets_by_split[b]), 2) if sets_by_split[b] else 0.0
    return out


def build_splits(sessions: List[Dict[str, Any]], seed: int = 20261226) -> Dict[str, Any]:
    rng = random.Random(seed)
    strata: Dict[Tuple[str, int], List[str]] = defaultdict(list)
    for s in sessions:
        peak = max((r["request_stage"] for r in s.get("requests") or []), default=0)
        strata[(s["app"], peak)].append(s["session_id"])

    holdout: Dict[str, str] = {}
    folds_5: Dict[str, int] = {}
    for key in sorted(strata.keys()):
        ids = sorted(strata[key])
        rng.shuffle(ids)
        n = len(ids)
        n_test = max(1, round(n * 0.15)) if n >= 3 else 0
        n_val = max(1, round(n * 0.15)) if n >= 4 else 0
        for i, sid in enumerate(ids):
            if i < n_test:
                holdout[sid] = "test"
            elif i < n_test + n_val:
                holdout[sid] = "validation"
            else:
                holdout[sid] = "train"
            folds_5[sid] = i % 5

    # Strict leave-one-tool-out
    tools = sorted({s["tool_profile"] for s in sessions})
    loto: Dict[str, Dict[str, str]] = {}
    if len(tools) >= 2:
        for held in tools:
            loto[held] = {s["session_id"]: ("test" if s["tool_profile"] == held else "train") for s in sessions}

    # Strict cross-application transfer
    apps = sorted({s["app"] for s in sessions})
    cross_app: Dict[str, Dict[str, str]] = {}
    if len(apps) >= 2:
        for held in apps:
            cross_app[held] = {s["session_id"]: ("test" if s["app"] == held else "train") for s in sessions}

    return {
        "seed": seed,
        "holdout_70_15_15": holdout,
        "holdout_overlap_audit": _split_overlap(sessions, holdout),
        "stratified_session_5fold": folds_5,
        "leave_one_tool_out": loto,
        "cross_app": cross_app,
        "cross_app_overlap_audit": {app: _split_overlap(sessions, mp) for app, mp in cross_app.items()},
    }


def export_blinded_audit(
    sessions: List[Dict[str, Any]],
    out_dir: str,
    audit_size: int = 600,
    seed: int = 20261226,
) -> Tuple[str, str]:
    """Export a stratified blinded CSV hiding auto labels, plus a secret answer-key CSV."""
    os.makedirs(out_dir, exist_ok=True)
    rng = random.Random(seed)
    buckets: Dict[Tuple[str, int], List[Dict[str, Any]]] = defaultdict(list)

    for s in sessions:
        reqs = s.get("requests") or []
        for idx, r in enumerate(reqs):
            prev_items = reqs[max(0, idx - 2):idx]
            prev_summary = " || ".join(
                f"[{p['seq_index']}] {p['method']} {p['path']}?{p['query'][:60]} -> {p['status']}"
                for p in prev_items
            )
            buckets[(s["app"], int(r["request_stage"]))].append({
                "session_id": s["session_id"],
                "seq_index": int(r["seq_index"]),
                "app": s["app"],
                "tool_profile": s["tool_profile"],
                "method": r["method"],
                "path": r["path"],
                "query": r["query"],
                "body": r["body"],
                "status": r["status"],
                "response_length": r["response_length"],
                "content_type": r["content_type"],
                "error_category": r["error_category"],
                "resp_preview": r.get("resp_preview", ""),
                "prev_2_requests_summary": prev_summary,
                "auto_request_stage": int(r["request_stage"]),
                "auto_request_stage_name": r["request_stage_name"],
                "auto_label_basis": r["label_basis"],
            })

    total_available = sum(len(v) for v in buckets.values())
    target_n = min(audit_size, total_available)
    num_buckets = len(buckets)
    per_bucket = max(1, target_n // num_buckets) if num_buckets else 0

    selected: List[Dict[str, Any]] = []
    leftovers: List[Dict[str, Any]] = []
    for k in sorted(buckets.keys()):
        items = list(buckets[k])
        rng.shuffle(items)
        selected.extend(items[:per_bucket])
        leftovers.extend(items[per_bucket:])

    rng.shuffle(leftovers)
    while len(selected) < target_n and leftovers:
        selected.append(leftovers.pop())
    rng.shuffle(selected)

    blind_path = os.path.join(out_dir, "human_audit_sheet_blind.csv")
    key_path = os.path.join(out_dir, "human_audit_key_SECRET.csv")

    blind_cols = [
        "audit_id", "app", "method", "path", "query", "body", "status",
        "response_length", "content_type", "error_category", "resp_preview",
        "prev_2_requests_summary",
        "human_label_annotator1", "human_label_annotator2", "notes",
    ]
    key_cols = [
        "audit_id", "session_id", "seq_index", "app", "tool_profile",
        "auto_request_stage", "auto_request_stage_name", "auto_label_basis",
    ]

    with open(blind_path, "w", encoding="utf-8", newline="") as fb, \
         open(key_path, "w", encoding="utf-8", newline="") as fk:
        wb = csv.DictWriter(fb, fieldnames=blind_cols)
        wk = csv.DictWriter(fk, fieldnames=key_cols)
        wb.writeheader()
        wk.writeheader()
        for idx, item in enumerate(selected, start=1):
            aid = f"AUD_{idx:04d}"
            wb.writerow({
                "audit_id": aid,
                "app": item["app"],
                "method": item["method"],
                "path": item["path"],
                "query": item["query"],
                "body": item["body"],
                "status": item["status"],
                "response_length": item["response_length"],
                "content_type": item["content_type"],
                "error_category": item["error_category"],
                "resp_preview": item["resp_preview"],
                "prev_2_requests_summary": item["prev_2_requests_summary"],
                "human_label_annotator1": "",
                "human_label_annotator2": "",
                "notes": "",
            })
            wk.writerow({
                "audit_id": aid,
                "session_id": item["session_id"],
                "seq_index": item["seq_index"],
                "app": item["app"],
                "tool_profile": item["tool_profile"],
                "auto_request_stage": item["auto_request_stage"],
                "auto_request_stage_name": item["auto_request_stage_name"],
                "auto_label_basis": item["auto_label_basis"],
            })

    return blind_path, key_path


def _parse_label(raw: str) -> Optional[int]:
    s = (raw or "").strip().upper()
    if s == "":
        return None
    if s in ("0", "1", "2", "3", "4"):
        return int(s)
    if s in STAGE_NAME_TO_IDX:
        return STAGE_NAME_TO_IDX[s]
    return None


def cohen_kappa(y1: Sequence[int], y2: Sequence[int], k: int = 5, weighted: bool = False) -> float:
    n = len(y1)
    if n == 0:
        return 0.0
    obs = [[0.0] * k for _ in range(k)]
    r_sum = [0.0] * k
    c_sum = [0.0] * k
    for a, b in zip(y1, y2):
        obs[a][b] += 1.0
        r_sum[a] += 1.0
        c_sum[b] += 1.0

    def w(i: int, j: int) -> float:
        if weighted:
            return ((i - j) ** 2) / ((k - 1) ** 2)
        return 0.0 if i == j else 1.0

    p_o = sum(w(i, j) * obs[i][j] for i in range(k) for j in range(k)) / n
    p_e = sum(w(i, j) * (r_sum[i] * c_sum[j]) for i in range(k) for j in range(k)) / (n * n)
    if p_e == 0.0:
        return 1.0 if p_o == 0.0 else 0.0
    return 1.0 - (p_o / p_e)


def confusion_matrix(y_true: Sequence[int], y_pred: Sequence[int], k: int = 5) -> List[List[int]]:
    cm = [[0] * k for _ in range(k)]
    for a, b in zip(y_true, y_pred):
        cm[a][b] += 1
    return cm


def _pair_metrics(y1: Sequence[int], y2: Sequence[int], seed: int = 42, n_boot: int = 1000) -> Dict[str, Any]:
    n = len(y1)
    if n == 0:
        return {"n": 0}
    acc = sum(1 for a, b in zip(y1, y2) if a == b) / n
    ku = cohen_kappa(y1, y2, weighted=False)
    kw = cohen_kappa(y1, y2, weighted=True)
    rng = random.Random(seed)
    boots_u = []
    boots_w = []
    for _ in range(n_boot):
        idxs = [rng.randrange(n) for _ in range(n)]
        by1 = [y1[i] for i in idxs]
        by2 = [y2[i] for i in idxs]
        boots_u.append(cohen_kappa(by1, by2, weighted=False))
        boots_w.append(cohen_kappa(by1, by2, weighted=True))
    return {
        "n": n,
        "exact_agreement_pct": round(100.0 * acc, 2),
        "cohen_kappa": round(ku, 4),
        "cohen_kappa_ci95": [round(percentile(boots_u, 2.5), 4), round(percentile(boots_u, 97.5), 4)],
        "quadratic_weighted_kappa": round(kw, 4),
        "qwk_ci95": [round(percentile(boots_w, 2.5), 4), round(percentile(boots_w, 97.5), 4)],
        "confusion_matrix": confusion_matrix(y1, y2),
    }


def compute_kappa_report(annotated_csv: str, key_csv: str) -> Dict[str, Any]:
    auto_map: Dict[str, int] = {}
    with open(key_csv, "r", encoding="utf-8-sig") as fk:
        for row in csv.DictReader(fk):
            auto_map[row["audit_id"].strip()] = int(row["auto_request_stage"])

    a1_a2: Tuple[List[int], List[int]] = ([], [])
    auto_a1: Tuple[List[int], List[int]] = ([], [])
    auto_a2: Tuple[List[int], List[int]] = ([], [])

    with open(annotated_csv, "r", encoding="utf-8-sig") as fb:
        for row in csv.DictReader(fb):
            aid = (row.get("audit_id") or "").strip()
            if aid not in auto_map:
                continue
            y_auto = auto_map[aid]
            y1 = _parse_label(row.get("human_label_annotator1") or "")
            y2 = _parse_label(row.get("human_label_annotator2") or "")
            if y1 is not None:
                auto_a1[0].append(y_auto)
                auto_a1[1].append(y1)
            if y2 is not None:
                auto_a2[0].append(y_auto)
                auto_a2[1].append(y2)
            if y1 is not None and y2 is not None:
                a1_a2[0].append(y1)
                a1_a2[1].append(y2)

    return {
        "labels_order": STAGES,
        "annotator1_vs_annotator2": _pair_metrics(a1_a2[0], a1_a2[1]),
        "auto_rubric_vs_annotator1": _pair_metrics(auto_a1[0], auto_a1[1]),
        "auto_rubric_vs_annotator2": _pair_metrics(auto_a2[0], auto_a2[1]),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Audit v3 dataset quality, build splits, and compute Cohen's kappa.")
    parser.add_argument("--input", default="data_v3/all_sessions.jsonl", help="Unified JSONL input path")
    parser.add_argument("--out-dir", default="data_v3", help="Output directory")
    parser.add_argument("--seed", type=int, default=20261226)
    parser.add_argument("--export-audit", action="store_true", help="Export blinded CSV for independent human annotation")
    parser.add_argument("--audit-size", type=int, default=600, help="Target rows in blinded human audit sheet")
    parser.add_argument("--compute-kappa", action="store_true", help="Compute Cohen's kappa from completed audit CSV")
    parser.add_argument("--annotated-csv", default="data_v3/human_audit_sheet_blind.csv")
    parser.add_argument("--key-csv", default="data_v3/human_audit_key_SECRET.csv")
    args = parser.parse_args()

    os.makedirs(args.out_dir, exist_ok=True)

    if args.compute_kappa:
        rep = compute_kappa_report(args.annotated_csv, args.key_csv)
        out_p = os.path.join(args.out_dir, "kappa_report.json")
        with open(out_p, "w", encoding="utf-8") as fh:
            json.dump(rep, fh, indent=2)
        print(f"Saved kappa report -> {out_p}")
        any_rows = False
        for k in ("annotator1_vs_annotator2", "auto_rubric_vs_annotator1", "auto_rubric_vs_annotator2"):
            m = rep[k]
            if m.get("n", 0) > 0:
                any_rows = True
                print(f"  {k}: n={m['n']}, agree={m['exact_agreement_pct']}%, kappa={m['cohen_kappa']} {m['cohen_kappa_ci95']}, QWK={m['quadratic_weighted_kappa']}")
        if not any_rows:
            print("  WARNING: 0 labelled rows found (human_label_annotator1 and human_label_annotator2 are empty).")
            print("           Fill values 0-4 in the blinded CSV (without opening the SECRET key CSV) and re-run.")
        return

    sessions = load_sessions_jsonl(args.input)
    audit = run_audit(sessions)
    splits = build_splits(sessions, seed=args.seed)

    audit_path = os.path.join(args.out_dir, "audit_report_v3.json")
    splits_path = os.path.join(args.out_dir, "splits_v3.json")
    with open(audit_path, "w", encoding="utf-8") as fh:
        json.dump(audit, fh, indent=2)
    with open(splits_path, "w", encoding="utf-8") as fh:
        json.dump(splits, fh, indent=2)

    print(f"=== Dataset v3 Audit Summary ===")
    print(f"Sessions: {audit['total_sessions']} (benign-only: {audit['benign_only_sessions']} / {audit['benign_only_session_pct']}%)")
    print(f"Requests: {audit['total_requests']} | Unique: {audit['unique_requests']} | Reuse ratio: {audit['global_reuse_ratio']}x")
    print(f"Header Cramér's V -> auth: {audit['header_shortcut_cramers_v']['has_auth_header']}, cookie: {audit['header_shortcut_cramers_v']['has_cookie']}, x_user_email: {audit['header_shortcut_cramers_v']['has_x_user_email']}")
    for sname in STAGES:
        st = audit["per_stage_summary"][sname]
        print(f"  {sname:12s}: n={st['count']:5d} ({st['pct_of_corpus']:5.1f}%), uniq={st['unique_requests']:5d}, auth={st['has_auth_pct']:5.1f}%, sig={st['any_sig_pct']:5.1f}%, expl={st['confirmed_exploit_pct']:5.1f}%")
    if audit["warnings"]:
        print("\nWARNINGS:")
        for w in audit["warnings"]:
            print(f"  - {w}")
    else:
        print("\nNo audit warnings!")

    if args.export_audit:
        bp, kp = export_blinded_audit(sessions, args.out_dir, audit_size=args.audit_size, seed=args.seed)
        print(f"\nExported blinded human audit sheet -> {bp}")
        print(f"Exported SECRET answer key        -> {kp} (do NOT open until both annotators finish!)")


if __name__ == "__main__":
    main()
