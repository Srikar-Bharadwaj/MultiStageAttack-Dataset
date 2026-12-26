"""
Cross-application external benchmark evaluation on the public HTTP Dataset CSIC 2010.

Downloads the 3 raw CSIC 2010 files from the verified public GitHub mirror
(msudol/Web-Application-Attack-Datasets) into data_external/csic2010/ if not
already cached, parses raw HTTP requests into the exact same artifact-free
request-only defensive feature representation (NO context, NO auth/cookie/header
shortcuts, NO response features since CSIC 2010 contains requests only), and
evaluates LR, RF, XGBoost, and TF-IDF char n-gram LR on binary Normal vs Anomalous
classification.

IMPORTANT: CSIC 2010 consists of isolated single HTTP requests (no multi-stage
session labels), so this tests cross-application / external-benchmark performance
of the Tier-1 request-level detection layer ONLY.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import urllib.request
from typing import Any, Dict, List, Tuple
from urllib.parse import urlsplit

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    f1_score,
    matthews_corrcoef,
    roc_auc_score,
)
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from .evaluate_v3 import recall_at_fpr
from .features_v3 import FeatureConfig, SessionFeatureExtractorV3

MIRROR_BASE = "https://raw.githubusercontent.com/msudol/Web-Application-Attack-Datasets/master/OriginalDataSets/csic_2010"
FILES = {
    "normal_train": "normalTrafficTraining.txt",
    "normal_test": "normalTrafficTest.txt",
    "anomalous_test": "anomalousTrafficTest.txt",
}


def download_csic2010(dest_dir: str) -> Dict[str, str]:
    os.makedirs(dest_dir, exist_ok=True)
    paths: Dict[str, str] = {}
    for key, fname in FILES.items():
        p = os.path.join(dest_dir, fname)
        if not os.path.exists(p) or os.path.getsize(p) < 100000:
            url = f"{MIRROR_BASE}/{fname}"
            print(f"[csic2010] Downloading {fname} ...")
            req = urllib.request.Request(url, headers={"User-Agent": "AcademicResearchPipeline/1.0"})
            with urllib.request.urlopen(req, timeout=60) as resp, open(p, "wb") as out:
                while True:
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    out.write(chunk)
        paths[key] = p
    return paths


def parse_csic_raw(path: str, label: int, max_items: int = 0) -> List[Dict[str, Any]]:
    """Parse raw CSIC 2010 HTTP request blocks separated by blank lines before GET/POST/PUT."""
    with open(path, "r", encoding="latin-1", errors="ignore") as fh:
        raw = fh.read().replace("\r\n", "\n")

    blocks: List[str] = []
    cur: List[str] = []
    for line in raw.split("\n"):
        if (line.startswith("GET http") or line.startswith("POST http") or line.startswith("PUT http") or line.startswith("DELETE http")) and cur:
            blocks.append("\n".join(cur))
            cur = [line]
            if max_items and len(blocks) >= max_items:
                break
        else:
            cur.append(line)
    if cur and (not max_items or len(blocks) < max_items):
        blocks.append("\n".join(cur))

    items: List[Dict[str, Any]] = []
    for blk in blocks:
        lines = blk.split("\n")
        start = lines[0].strip().split()
        if len(start) < 2:
            continue
        method = start[0].upper()
        sp = urlsplit(start[1])
        body = ""
        # Body begins after first blank line that has non-empty content following it
        in_body = False
        body_lines = []
        for ln in lines[1:]:
            if not in_body:
                if ln.strip() == "":
                    in_body = True
            else:
                if ln.strip():
                    body_lines.append(ln.strip())
        body = "&".join(body_lines)
        items.append({
            "method": method,
            "path": sp.path or "/",
            "query": sp.query,
            "body": body,
            "status": 0,
            "response_length": 0,
            "content_type": "",
            "has_sql_error": False,
            "has_stack_trace": False,
            "has_auth_header": False,
            "has_cookie": False,
            "has_x_user_email": False,
            "inter_arrival_s": 0.0,
            "label": label,
        })
    return items


def _featurize(items: List[Dict[str, Any]]) -> Tuple[np.ndarray, np.ndarray, List[str]]:
    cfg = FeatureConfig(
        include_context=False,
        include_auth_headers=False,
        include_identity_header=False,
        include_position=False,
        include_timing=False,
    )
    # Zero out response-dependent columns because CSIC 2010 has NO responses!
    names = cfg.feature_names()
    resp_cols = {"status_2xx", "status_3xx", "status_4xx", "status_5xx", "log_resp_len", "has_sql_error", "has_stack_trace", "is_json_resp", "is_html_resp"}
    keep_idx = [i for i, n in enumerate(names) if n not in resp_cols]
    X_rows = []
    texts = []
    y = np.zeros(len(items), dtype=np.int32)
    ext = SessionFeatureExtractorV3(cfg)
    for i, it in enumerate(items):
        ext.reset()
        full_v = ext.extract(it)
        X_rows.append([full_v[j] for j in keep_idx])
        texts.append(f"{it['method']} {it['path']}?{it['query']} {it['body'][:400]}")
        y[i] = int(it["label"])
    return np.asarray(X_rows, dtype=np.float32), y, texts


def _metrics(y_true: np.ndarray, p_pos: np.ndarray, thr: float = 0.5) -> Dict[str, Any]:
    yp = (p_pos >= thr).astype(np.int32)
    ben = y_true == 0
    out = {
        "n": int(len(y_true)),
        "accuracy": round(float(accuracy_score(y_true, yp)), 4),
        "macro_f1": round(float(f1_score(y_true, yp, average="macro")), 4),
        "binary_f1": round(float(f1_score(y_true, yp)), 4),
        "mcc": round(float(matthews_corrcoef(y_true, yp)), 4),
        "benign_fpr": round(float((yp[ben] == 1).mean()), 4),
        "roc_auc": round(float(roc_auc_score(y_true, p_pos)), 4),
        "pr_auc": round(float(average_precision_score(y_true, p_pos)), 4),
    }
    out.update(recall_at_fpr(y_true, p_pos))
    return out


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate Tier-1 request-only detectors on public CSIC 2010.")
    parser.add_argument("--data-dir", default="data_external/csic2010")
    parser.add_argument("--out-dir", default="results_combined")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--max-per-file", type=int, default=15000, help="Cap per file for fast CPU run (0 = full)")
    args = parser.parse_args()

    os.makedirs(args.out_dir, exist_ok=True)
    paths = download_csic2010(args.data_dir)
    n_tr = parse_csic_raw(paths["normal_train"], 0, max_items=args.max_per_file)
    n_te = parse_csic_raw(paths["normal_test"], 0, max_items=args.max_per_file)
    a_all = parse_csic_raw(paths["anomalous_test"], 1, max_items=args.max_per_file)

    # Deduplicate exact (method, path, query, body) across splits to prevent leakage!
    rng = random.Random(args.seed)
    all_items = n_tr + n_te + a_all
    uniq_map: Dict[Tuple[str, str, str, str], Dict[str, Any]] = {}
    for it in all_items:
        k = (it["method"], it["path"], it["query"], it["body"][:200])
        if k not in uniq_map:
            uniq_map[k] = it
    dedup = list(uniq_map.values())
    rng.shuffle(dedup)
    cut_tr = int(0.7 * len(dedup))
    tr_items = dedup[:cut_tr]
    te_items = dedup[cut_tr:]

    X_tr, y_tr, txt_tr = _featurize(tr_items)
    X_te, y_te, txt_te = _featurize(te_items)

    import xgboost as xgb

    results: Dict[str, Any] = {
        "dataset": "CSIC 2010 HTTP Dataset (msudol GitHub archive)",
        "raw_parsed_counts": {"normal_train": len(n_tr), "normal_test": len(n_te), "anomalous_test": len(a_all)},
        "deduplicated_total": len(dedup),
        "train_size": len(tr_items),
        "test_size": len(te_items),
        "test_positive_rate": round(float(y_te.mean()), 4),
        "models": {},
    }

    lr = Pipeline([("sc", StandardScaler()), ("clf", LogisticRegression(max_iter=600, class_weight="balanced", random_state=args.seed))])
    lr.fit(X_tr, y_tr)
    results["models"]["T1_request_only_LR"] = _metrics(y_te, lr.predict_proba(X_te)[:, 1])

    rf = RandomForestClassifier(n_estimators=200, max_depth=16, min_samples_leaf=2, class_weight="balanced_subsample", n_jobs=1, random_state=args.seed)
    rf.fit(X_tr, y_tr)
    results["models"]["T1_request_only_RF"] = _metrics(y_te, rf.predict_proba(X_te)[:, 1])

    xg = xgb.XGBClassifier(n_estimators=300, max_depth=6, learning_rate=0.05, subsample=0.85, colsample_bytree=0.85, tree_method="hist", eval_metric="logloss", n_jobs=1, random_state=args.seed)
    xg.fit(X_tr, y_tr)
    results["models"]["T1_request_only_XGB"] = _metrics(y_te, xg.predict_proba(X_te)[:, 1])

    tf = Pipeline([("tfidf", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), max_features=15000, sublinear_tf=True)), ("clf", LogisticRegression(max_iter=600, class_weight="balanced", C=2.0, random_state=args.seed))])
    tf.fit(txt_tr, y_tr)
    results["models"]["T1_raw_text_TFIDF_LR"] = _metrics(y_te, tf.predict_proba(txt_te)[:, 1])

    out_p = os.path.join(args.out_dir, "csic2010_results.json")
    with open(out_p, "w", encoding="utf-8") as fh:
        json.dump(results, fh, indent=2)

    print(f"=== CSIC 2010 Deduplicated External Benchmark (n_train={len(tr_items)}, n_test={len(te_items)}) ===")
    for mn, m in results["models"].items():
        print(f"  {mn:22s} | acc={m['accuracy']:.4f} | F1={m['binary_f1']:.4f} | MCC={m['mcc']:.4f} | FPR={m['benign_fpr']:.4f} | AUC={m['roc_auc']:.4f} | R@5%={m['recall_at_fpr_5pct']:.4f}")
    print(f"Saved -> {out_p}")


if __name__ == "__main__":
    main()
