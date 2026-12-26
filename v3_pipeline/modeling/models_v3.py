"""
Controlled 4-tier model ladder & novel architectures for v3 (R1 #1, #5, #6, #7; R2 #1, #5, #6, #7, #10).

Tier 1 (Truly stateless single-request models — context features strictly OFF):
  - LogisticRegression (scaled)
  - RandomForest
  - XGBoost-stateless
  - Char n-gram TF-IDF + LogisticRegression (raw request text only)

Tier 2 (Windowed non-recurrent model — causal context window features ON):
  - XGBoost-windowed

Tier 3 (True causal sequential models — trained on padded session sequences):
  - Causal LSTM (multi-seed averaged)
  - Causal GRU (multi-seed averaged)
  - Causal Dilated 1D-CNN / TCN (multi-seed averaged)

Tier 4 (Proposed principled architectures):
  - Multi-Task Causal Sequence Model (shared causal GRU/LSTM trunk with 3 heads:
      (a) current 5-stage classification,
      (b) auxiliary binary attack-vs-benign gate,
      (c) direct next-distinct-stage forecasting head trained ONLY at true phase changes!).
  - Two-Stage Hierarchical Low-FPR Detector:
      Stage A: calibrated binary Benign-vs-Attack gate tuned on validation to target FPR (e.g. 5%).
      Stage B: 4-class Attack-Stage classifier (Recon / Fuzzing / Injection / Exploitation) invoked
      ONLY when Stage A flags an attack. Directly reduces alert fatigue on benign traffic!
"""

from __future__ import annotations

import os
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

os.environ.setdefault("CUDA_VISIBLE_DEVICES", "-1")
os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "2")

NUM_CLASSES = 5


def compute_class_weights_sqrt(y: np.ndarray, k: int = NUM_CLASSES) -> Dict[int, float]:
    counts = np.bincount(y.astype(int), minlength=k).astype(np.float64)
    total = counts.sum()
    weights = {}
    for c in range(k):
        if counts[c] > 0:
            weights[c] = float(np.sqrt(total / (k * counts[c])))
        else:
            weights[c] = 1.0
    mean_w = float(np.mean(list(weights.values())))
    return {c: w / mean_w for c, w in weights.items()}


def fit_stateless_lr(X_tr: np.ndarray, y_tr: np.ndarray, seed: int = 42) -> Pipeline:
    pipe = Pipeline([
        ("scaler", StandardScaler()),
        ("clf", LogisticRegression(max_iter=600, class_weight="balanced", random_state=seed)),
    ])
    pipe.fit(X_tr, y_tr)
    return pipe


def fit_stateless_rf(X_tr: np.ndarray, y_tr: np.ndarray, seed: int = 42) -> RandomForestClassifier:
    clf = RandomForestClassifier(
        n_estimators=250,
        max_depth=14,
        min_samples_leaf=2,
        class_weight="balanced_subsample",
        n_jobs=1,
        random_state=seed,
    )
    clf.fit(X_tr, y_tr)
    return clf


def fit_tfidf_lr(texts_tr: List[str], y_tr: np.ndarray, seed: int = 42) -> Pipeline:
    pipe = Pipeline([
        ("tfidf", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), max_features=12000, sublinear_tf=True)),
        ("clf", LogisticRegression(max_iter=600, class_weight="balanced", C=2.0, random_state=seed)),
    ])
    pipe.fit(texts_tr, y_tr)
    return pipe


def predict_proba_full(model: Any, X: Any, k: int = NUM_CLASSES) -> np.ndarray:
    """Guarantee (N, k) probability matrix even if a training fold missed a rare class."""
    raw = model.predict_proba(X)
    clf = model.named_steps["clf"] if isinstance(model, Pipeline) else model
    classes = np.asarray(clf.classes_, dtype=int)
    if len(classes) == k and np.array_equal(classes, np.arange(k)):
        return raw.astype(np.float64)
    out = np.zeros((raw.shape[0], k), dtype=np.float64)
    for j, c in enumerate(classes):
        if 0 <= c < k:
            out[:, c] = raw[:, j]
    return out


def fit_xgboost(
    X_tr: np.ndarray,
    y_tr: np.ndarray,
    X_val: np.ndarray,
    y_val: np.ndarray,
    seed: int = 42,
    k: int = NUM_CLASSES,
) -> Any:
    import xgboost as xgb

    cw = compute_class_weights_sqrt(y_tr, k=k)
    sw = np.array([cw[int(y)] for y in y_tr], dtype=np.float32)

    present = sorted(set(int(v) for v in y_tr))
    if len(present) < 2:
        raise ValueError("Need at least 2 classes in training split for XGBoost")

    if k == 2:
        model = xgb.XGBClassifier(
            n_estimators=400,
            max_depth=6,
            learning_rate=0.05,
            subsample=0.85,
            colsample_bytree=0.85,
            reg_lambda=1.5,
            eval_metric="logloss",
            tree_method="hist",
            n_jobs=1,
            early_stopping_rounds=25,
            random_state=seed,
        )
        model.fit(X_tr, y_tr, sample_weight=sw, eval_set=[(X_val, y_val)], verbose=False)
        return model

    model = xgb.XGBClassifier(
        objective="multi:softprob",
        num_class=k,
        n_estimators=400,
        max_depth=6,
        learning_rate=0.04,
        subsample=0.85,
        colsample_bytree=0.85,
        reg_lambda=1.5,
        eval_metric="mlogloss",
        tree_method="hist",
        n_jobs=1,
        early_stopping_rounds=25,
        random_state=seed,
    )
    # Remap defensively if any class missing in tiny synthetic/test splits
    label_map = {c: i for i, c in enumerate(present)}
    inv_map = {i: c for c, i in label_map.items()}
    if len(present) < k:
        y_tr_m = np.array([label_map[int(v)] for v in y_tr], dtype=np.int32)
        val_mask = np.isin(y_val, present)
        X_val_m = X_val[val_mask] if val_mask.any() else X_tr[:10]
        y_val_m = np.array([label_map[int(v)] for v in (y_val[val_mask] if val_mask.any() else y_tr[:10])], dtype=np.int32)
        model.set_params(num_class=len(present))
        model.fit(X_tr, y_tr_m, sample_weight=sw, eval_set=[(X_val_m, y_val_m)], verbose=False)
        model._v3_inv_map = inv_map
        model._v3_k = k
    else:
        model.fit(X_tr, y_tr, sample_weight=sw, eval_set=[(X_val, y_val)], verbose=False)
        model._v3_inv_map = None
        model._v3_k = k
    return model


def predict_xgb_proba(model: Any, X: np.ndarray) -> np.ndarray:
    probs = model.predict_proba(X).astype(np.float64)
    inv_map = getattr(model, "_v3_inv_map", None)
    k = getattr(model, "_v3_k", probs.shape[1])
    if inv_map is None:
        return probs
    out = np.zeros((probs.shape[0], k), dtype=np.float64)
    for j in range(probs.shape[1]):
        out[:, inv_map[j]] = probs[:, j]
    return out


# ---- Sequence batch packing (strictly causal padding) ----------------------------

def pack_sessions(
    session_X: List[np.ndarray],
    session_y: List[np.ndarray],
    scaler: Optional[StandardScaler] = None,
    max_len: Optional[int] = None,
) -> Tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray, np.ndarray, StandardScaler]:
    """
    Pack variable-length session arrays into padded tensors for causal sequence training.
    Returns: (X_pad, y_stage_pad, y_bin_pad, y_next_pad, mask_pad, scaler)
      - y_next_pad[i, t] = next DISTINCT stage after t if a transition occurs at t+1,
        else -1 (masked out by next_weight in multi-task loss!).
    """
    flat_X = np.vstack(session_X)
    if scaler is None:
        scaler = StandardScaler()
        scaler.fit(flat_X)
    scaled = [scaler.transform(x).astype(np.float32) for x in session_X]

    L = max_len or max(len(x) for x in scaled)
    D = scaled[0].shape[1]
    N = len(scaled)
    X_pad = np.zeros((N, L, D), dtype=np.float32)
    y_pad = np.zeros((N, L), dtype=np.int32)
    yb_pad = np.zeros((N, L), dtype=np.float32)
    yn_pad = np.zeros((N, L), dtype=np.int32)
    mask = np.zeros((N, L), dtype=np.float32)
    next_mask = np.zeros((N, L), dtype=np.float32)

    for i, (xs, ys) in enumerate(zip(scaled, session_y)):
        tlen = min(len(xs), L)
        X_pad[i, :tlen] = xs[:tlen]
        y_pad[i, :tlen] = ys[:tlen]
        yb_pad[i, :tlen] = (ys[:tlen] > 0).astype(np.float32)
        mask[i, :tlen] = 1.0
        for t in range(tlen - 1):
            if ys[t + 1] != ys[t]:
                yn_pad[i, t] = ys[t + 1]
                next_mask[i, t] = 1.0
    return X_pad, y_pad, yb_pad, yn_pad, np.stack([mask, next_mask], axis=-1), scaler


def _flatten_masked(probs_pad: np.ndarray, mask: np.ndarray) -> np.ndarray:
    rows = []
    for i in range(probs_pad.shape[0]):
        valid = mask[i] > 0.5
        rows.append(probs_pad[i, valid])
    return np.vstack(rows).astype(np.float64)


def fit_causal_seq_model(
    arch: str,  # "lstm" | "gru" | "tcn"
    session_X_tr: List[np.ndarray],
    session_y_tr: List[np.ndarray],
    session_X_val: List[np.ndarray],
    session_y_val: List[np.ndarray],
    seed: int = 42,
    epochs: int = 30,
    batch_size: int = 32,
) -> Tuple[Any, StandardScaler]:
    import tensorflow as tf
    from tensorflow import keras
    from tensorflow.keras import layers

    tf.keras.utils.set_random_seed(seed)
    L = max(max(len(x) for x in session_X_tr), max(len(x) for x in session_X_val))
    X_tr, y_tr, _, _, m_tr, scaler = pack_sessions(session_X_tr, session_y_tr, max_len=L)
    X_va, y_va, _, _, m_va, _ = pack_sessions(session_X_val, session_y_val, scaler=scaler, max_len=L)
    sw_tr = m_tr[..., 0].copy()
    cw = compute_class_weights_sqrt(np.concatenate(session_y_tr), k=NUM_CLASSES)
    for c, w in cw.items():
        sw_tr[y_tr == c] *= w
    sw_va = m_va[..., 0].copy()

    D = X_tr.shape[2]
    inp = keras.Input(shape=(None, D))
    if arch == "lstm":
        h = layers.Masking(mask_value=0.0)(inp)
        h = layers.LSTM(64, return_sequences=True, dropout=0.2, recurrent_dropout=0.1,
                        kernel_regularizer=keras.regularizers.l2(1e-4))(h)
        h = layers.Dense(32, activation="relu")(h)
    elif arch == "gru":
        h = layers.Masking(mask_value=0.0)(inp)
        h = layers.GRU(64, return_sequences=True, dropout=0.2, recurrent_dropout=0.1,
                       kernel_regularizer=keras.regularizers.l2(1e-4))(h)
        h = layers.Dense(32, activation="relu")(h)
    elif arch == "tcn":
        h = inp
        for dilation in (1, 2, 4):
            h = layers.Conv1D(64, kernel_size=3, dilation_rate=dilation, padding="causal",
                              activation="relu", kernel_regularizer=keras.regularizers.l2(1e-4))(h)
            h = layers.Dropout(0.2)(h)
        h = layers.Dense(32, activation="relu")(h)
    else:
        raise ValueError(f"Unknown sequence arch: {arch}")

    out = layers.Dense(NUM_CLASSES, activation="softmax")(h)
    model = keras.Model(inp, out)
    model.compile(optimizer=keras.optimizers.Adam(1e-3), loss="sparse_categorical_crossentropy")
    cb = [keras.callbacks.EarlyStopping(monitor="val_loss", patience=6, restore_best_weights=True)]
    model.fit(
        X_tr, y_tr,
        sample_weight=sw_tr,
        validation_data=(X_va, y_va, sw_va),
        epochs=epochs,
        batch_size=min(batch_size, max(4, len(X_tr))),
        callbacks=cb,
        verbose=0,
    )
    return model, scaler


def predict_causal_seq_proba(
    model: Any,
    scaler: StandardScaler,
    session_X: List[np.ndarray],
) -> np.ndarray:
    dummy_y = [np.zeros(len(x), dtype=np.int32) for x in session_X]
    X_pad, _, _, _, m_pad, _ = pack_sessions(session_X, dummy_y, scaler=scaler)
    probs = model.predict(X_pad, verbose=0)
    return _flatten_masked(probs, m_pad[..., 0])


def fit_multitask_causal_model(
    session_X_tr: List[np.ndarray],
    session_y_tr: List[np.ndarray],
    session_X_val: List[np.ndarray],
    session_y_val: List[np.ndarray],
    seed: int = 42,
    epochs: int = 35,
    batch_size: int = 32,
) -> Tuple[Any, StandardScaler]:
    """
    Proposed Tier-4 Multi-Task Causal Sequence Model:
      Shared causal GRU trunk ->
        1) `stage`: 5-class current attack stage head
        2) `binary`: auxiliary binary benign-vs-attack head
        3) `next_stage`: direct next-distinct-stage forecasting head (masked to true transitions!)
    """
    import tensorflow as tf
    from tensorflow import keras
    from tensorflow.keras import layers

    tf.keras.utils.set_random_seed(seed)
    L = max(max(len(x) for x in session_X_tr), max(len(x) for x in session_X_val))
    X_tr, y_tr, yb_tr, yn_tr, m_tr, scaler = pack_sessions(session_X_tr, session_y_tr, max_len=L)
    X_va, y_va, yb_va, yn_va, m_va, _ = pack_sessions(session_X_val, session_y_val, scaler=scaler, max_len=L)

    cw = compute_class_weights_sqrt(np.concatenate(session_y_tr), k=NUM_CLASSES)
    sw_stage_tr = m_tr[..., 0].copy()
    for c, w in cw.items():
        sw_stage_tr[y_tr == c] *= w
    sw_bin_tr = m_tr[..., 0].copy()
    sw_next_tr = m_tr[..., 1].copy()

    D = X_tr.shape[2]
    inp = keras.Input(shape=(None, D))
    h = layers.Masking(mask_value=0.0)(inp)
    h1 = layers.GRU(64, return_sequences=True, dropout=0.2, recurrent_dropout=0.1,
                    kernel_regularizer=keras.regularizers.l2(1e-4))(h)
    h_shared = layers.Dense(48, activation="relu")(h1)
    h_shared = layers.Dropout(0.2)(h_shared)

    stage_out = layers.Dense(NUM_CLASSES, activation="softmax", name="stage")(h_shared)
    bin_out = layers.Dense(1, activation="sigmoid", name="binary")(h_shared)
    # Transition head fuses shared hidden state with predicted current-stage distribution!
    next_in = layers.Concatenate()([h_shared, stage_out])
    next_h = layers.Dense(32, activation="relu")(next_in)
    next_out = layers.Dense(NUM_CLASSES, activation="softmax", name="next_stage")(next_h)

    model = keras.Model(inp, {"stage": stage_out, "binary": bin_out, "next_stage": next_out})
    model.compile(
        optimizer=keras.optimizers.Adam(1e-3),
        loss={
            "stage": "sparse_categorical_crossentropy",
            "binary": "binary_crossentropy",
            "next_stage": "sparse_categorical_crossentropy",
        },
        loss_weights={"stage": 1.0, "binary": 0.5, "next_stage": 0.5},
    )
    cb = [keras.callbacks.EarlyStopping(monitor="val_loss", patience=6, restore_best_weights=True)]
    model.fit(
        X_tr,
        {"stage": y_tr, "binary": yb_tr[..., None], "next_stage": yn_tr},
        sample_weight={"stage": sw_stage_tr, "binary": sw_bin_tr, "next_stage": sw_next_tr},
        validation_data=(
            X_va,
            {"stage": y_va, "binary": yb_va[..., None], "next_stage": yn_va},
            {"stage": m_va[..., 0], "binary": m_va[..., 0], "next_stage": m_va[..., 1]},
        ),
        epochs=epochs,
        batch_size=min(batch_size, max(4, len(X_tr))),
        callbacks=cb,
        verbose=0,
    )
    return model, scaler


def predict_multitask_outputs(
    model: Any,
    scaler: StandardScaler,
    session_X: List[np.ndarray],
) -> Dict[str, np.ndarray]:
    dummy_y = [np.zeros(len(x), dtype=np.int32) for x in session_X]
    X_pad, _, _, _, m_pad, _ = pack_sessions(session_X, dummy_y, scaler=scaler)
    preds = model.predict(X_pad, verbose=0)
    mask = m_pad[..., 0]
    p_stage = _flatten_masked(preds["stage"], mask)
    p_bin = _flatten_masked(preds["binary"], mask).reshape(-1)
    p_next = _flatten_masked(preds["next_stage"], mask)
    return {"stage": p_stage, "binary": p_bin, "next_stage": p_next}


def fit_hierarchical_low_fpr(
    X_tr: np.ndarray,
    y_tr: np.ndarray,
    X_val: np.ndarray,
    y_val: np.ndarray,
    target_fpr: float = 0.05,
    seed: int = 42,
) -> Dict[str, Any]:
    """
    Proposed Tier-4 Two-Stage Hierarchical Low-FPR Detector:
      Gate A: Binary Benign (0) vs Attack (1) XGBoost classifier with threshold
              chosen on validation to achieve FPR <= target_fpr.
      Head B: 4-class Attack-Stage XGBoost classifier (1..4) trained on attack rows.
    """
    yb_tr = (y_tr > 0).astype(np.int32)
    yb_va = (y_val > 0).astype(np.int32)
    gate = fit_xgboost(X_tr, yb_tr, X_val, yb_va, seed=seed, k=2)
    p_val_atk = gate.predict_proba(X_val)[:, 1]
    benign_scores = p_val_atk[yb_va == 0]
    if len(benign_scores) > 0:
        # Strict threshold at (1 - target_fpr) quantile of benign validation scores
        threshold = float(np.quantile(benign_scores, min(0.999, max(0.5, 1.0 - target_fpr))))
    else:
        threshold = 0.5

    atk_tr = y_tr > 0
    atk_va = y_val > 0
    y4_tr = (y_tr[atk_tr] - 1).astype(np.int32)
    y4_va = (y_val[atk_va] - 1).astype(np.int32) if atk_va.any() else y4_tr[:5]
    X4_va = X_val[atk_va] if atk_va.any() else X_tr[atk_tr][:5]
    stage_head = fit_xgboost(X_tr[atk_tr], y4_tr, X4_va, y4_va, seed=seed, k=4)
    return {"gate": gate, "stage_head": stage_head, "threshold": threshold, "target_fpr": target_fpr}


def predict_hierarchical_low_fpr(bundle: Dict[str, Any], X: np.ndarray) -> Tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Returns (y_pred_5class, p_attack_binary, p_combined_5class)."""
    p_atk = bundle["gate"].predict_proba(X)[:, 1].astype(np.float64)
    p_4 = predict_xgb_proba(bundle["stage_head"], X)
    p_5 = np.zeros((X.shape[0], NUM_CLASSES), dtype=np.float64)
    p_5[:, 0] = 1.0 - p_atk
    p_5[:, 1:] = p_atk[:, None] * p_4
    thr = bundle["threshold"]
    y_pred = np.zeros(X.shape[0], dtype=np.int32)
    flagged = p_atk >= thr
    if flagged.any():
        y_pred[flagged] = 1 + np.argmax(p_4[flagged], axis=1).astype(np.int32)
    return y_pred, p_atk, p_5
