"""Automated unit tests for Phase 2/3 causal features, zero lookahead, metrics & models."""

from __future__ import annotations

import os
import sys

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from modeling.evaluate_v3 import (
    compute_classification_metrics,
    compute_session_alert_metrics,
    evaluate_next_distinct_stage,
)
from modeling.features_v3 import FeatureConfig, SessionFeatureExtractorV3, extract_session_matrix
from modeling.models_v3 import fit_hierarchical_low_fpr, predict_hierarchical_low_fpr


def _sample_req(path="/rest/products/search", query="q=apple", status=200, rlen=500, xmail=False, auth=False):
    return {
        "method": "GET",
        "path": path,
        "query": query,
        "body": "",
        "status": status,
        "response_length": rlen,
        "content_type": "application/json",
        "has_sql_error": status >= 500,
        "has_stack_trace": False,
        "has_auth_header": auth,
        "has_cookie": False,
        "has_x_user_email": xmail,
        "inter_arrival_s": 0.4,
    }


def test_strict_causality_and_artifact_exclusion():
    cfg = FeatureConfig()  # clean default
    names = cfg.feature_names()
    assert "has_x_user_email" not in names
    assert "has_auth_header" not in names
    assert "log_request_index" not in names

    r1 = _sample_req(query="q=apple")
    r2 = _sample_req(query="q=banana", status=404)
    r3 = _sample_req(query="q=1' UNION SELECT 1,2--", status=500, rlen=2000)

    prefix_mat = extract_session_matrix({"requests": [r1, r2]}, cfg)
    full_mat = extract_session_matrix({"requests": [r1, r2, r3]}, cfg)
    assert len(full_mat[0]) == len(names)
    assert np.allclose(prefix_mat[0], full_mat[0], atol=1e-12)
    assert np.allclose(prefix_mat[1], full_mat[1], atol=1e-12)

    # Confirm header shortcut flags have zero effect under clean FeatureConfig
    r1_hdr = _sample_req(query="q=apple", xmail=True, auth=True)
    m1 = extract_session_matrix({"requests": [r1]}, cfg)
    m2 = extract_session_matrix({"requests": [r1_hdr]}, cfg)
    assert np.allclose(m1, m2, atol=1e-12)


def test_online_matches_batch_extraction():
    cfg = FeatureConfig(include_context=True, include_timing=True)
    reqs = [
        _sample_req(query="q=a"),
        _sample_req(query="q=-1", status=400),
        _sample_req(path="/admin", query="", status=403),
        _sample_req(query="q=' OR 1=1--", status=500),
    ]
    batch = extract_session_matrix({"requests": reqs}, cfg)
    online_ext = SessionFeatureExtractorV3(cfg)
    online = [online_ext.extract(r) for r in reqs]
    assert np.allclose(batch, online, atol=1e-12)


def test_hierarchical_low_fpr_and_metrics():
    rng = np.random.default_rng(7)
    X_tr = rng.normal(size=(150, 8)).astype(np.float32)
    y_tr = np.repeat(np.arange(5, dtype=np.int32), 30)
    X_tr += (y_tr[:, None] * 0.9)
    X_va = rng.normal(size=(75, 8)).astype(np.float32)
    y_va = np.repeat(np.arange(5, dtype=np.int32), 15)
    X_va += (y_va[:, None] * 0.9)

    bundle = fit_hierarchical_low_fpr(X_tr, y_tr, X_va, y_va, target_fpr=0.05, seed=7)
    yp, p_atk, p5 = predict_hierarchical_low_fpr(bundle, X_va)
    m = compute_classification_metrics(y_va, yp, p5, p_attack_override=p_atk)
    assert m["accuracy"] > 0.5
    assert "recall_at_fpr_5pct" in m

    sa = compute_session_alert_metrics([y_va[:15], y_va[15:45]], [yp[:15], yp[15:45]], min_stage=2, k_of_m=(2, 5))
    assert sa["benign_sessions"] == 1 and sa["attack_sessions"] == 1

    fc = evaluate_next_distinct_stage([np.array([0, 0, 1, 2, 3])], [np.array([0, 0, 1, 2, 3])], None, [np.array([0, 1, 2, 3, 4])])
    assert fc["n_transitions"] == 3
