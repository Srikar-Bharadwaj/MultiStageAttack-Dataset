# Verified Publication Tables (Auto-Generated from `results_combined/`)

> **Zero manual edits:** Every value below is read directly from the verified JSON outputs.
> **No AI-generated claims:** Accurately describe all captures as real Burp Suite / live local testbed recordings and public benchmark CSIC 2010.

## Table 1: Combined Local Corpus vs. Archived Legacy MongoDB Export

| Corpus | Sessions | Total Requests | Unique Tuples | Reuse Ratio | Benign-Only Sessions | Telemetry Dropped |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Primary Combined Real Corpus** (`SQLrequests` + `Stage_2..4` + `live_augmentor`) | 151 | 4,219 | 908 | 4.65x | 29 (19.21%) | 71 |
| Archived MongoDB Export (`generated_http_sessions.json`, 100% GET) | 500 | 11,853 | 59 | 200.9x | 36 (7.2%) | N/A |

### Table 1b: Per-Stage Breakdown & Header Association (Primary Combined Corpus)

| Stage | Requests (%) | Unique | Reuse | Auth Header (%) | SQLi/XSS Sig. (%) | Confirmed Exploit (%) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| NORMAL | 2,717 (64.4%) | 687 | 3.95x | 27.2% | 0.0% | 0.0% |
| RECON | 985 (23.4%) | 56 | 17.59x | 22.6% | 0.0% | 0.0% |
| FUZZING | 249 (5.9%) | 92 | 2.71x | 1.6% | 0.0% | 0.0% |
| INJECTION | 256 (6.1%) | 75 | 3.41x | 0.0% | 100.0% | 0.0% |
| EXPLOITATION | 12 (0.3%) | 4 | 3.0x | 0.0% | 100.0% | 100.0% |

*Header Cramér's V vs. `request_stage`:* `has_auth_header` = **0.2021**, `has_cookie` = **0.3182**, `has_x_user_email` = **0.38** (all excluded by default from the clean 46-feature configuration).

## Table 2: Controlled 4-Tier Context Ladder (Held-Out Split, n = 665, 46 Artifact-Free Features)

| Model | Accuracy | Macro-F1 | MCC | Benign FPR | ROC-AUC | PR-AUC | Recall @ 5% FPR | ECE |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `T1_stateless_LR` | 92.03% | 0.9327 | 0.8611 | 11.74% | 0.9579 | 0.8956 | 58.56% | 0.0543 |
| `T1_stateless_RF` | 94.14% | 0.9578 | 0.8935 | 8.35% | 0.9766 | 0.9380 | 80.18% | 0.0194 |
| `T1_stateless_TFIDF_LR` | 94.74% | 0.9178 | 0.9023 | 7.00% | 0.9753 | 0.9367 | 75.23% | 0.0399 |
| `T1_stateless_XGB` | 93.68% | 0.9520 | 0.8858 | 8.80% | 0.9726 | 0.9223 | 70.27% | 0.0214 |
| `T2_windowed_XGB` | 93.98% | 0.9524 | 0.8890 | 7.67% | 0.9781 | 0.9441 | 89.19% | 0.0309 |
| `T4_hierarchical_lowFPR` | 94.74% | 0.9550 | 0.8976 | 4.97% | 0.9782 | 0.9437 | 95.95% | 0.0219 |
| `T3_causal_LSTM` | 89.17% | 0.8305 | 0.7999 | 11.51% | 0.9545 | 0.8929 | 74.32% | 0.0766 |
| `T3_ensemble_XGB_LSTM` | 93.98% | 0.9506 | 0.8888 | 7.90% | 0.9821 | 0.9643 | 90.99% | 0.0070 |
| `T3_causal_GRU` | 90.98% | 0.8712 | 0.8360 | 11.29% | 0.9662 | 0.9204 | 82.88% | 0.0327 |
| `T3_causal_TCN` | 91.13% | 0.8375 | 0.8340 | 9.71% | 0.9712 | 0.9361 | 86.94% | 0.0090 |
| `T4_multitask_causal_GRU` | 90.68% | 0.8326 | 0.8309 | 11.29% | 0.9697 | 0.9331 | 81.98% | 0.0209 |

### Paired Session-Clustered Bootstrap Differences (1,000 Resamples)

| Comparison | Diff (Accuracy) | 95% CI | p-value |
| :--- | :---: | :---: | :---: |
| `T2_windowed_vs_T1_stateless_XGB` | +0.30 pp | [-0.95, +1.83] | 0.7800 |
| `T4_multitask_vs_T1_stateless_XGB` | -3.01 pp | [-6.32, -0.73] | 0.0120 |
| `T3_ensemble_vs_T2_windowed_XGB` | +0.00 pp | [-0.97, +1.03] | 1.0000 |

## Table 3: Per-Class Performance (`T4_hierarchical_lowFPR` on Held-Out Split)

| Stage | Precision | Recall | F1-Score | Test Support |
| :--- | :---: | :---: | :---: | :---: |
| NORMAL | 97.91% | 95.03% | 0.9645 | 443 |
| RECON | 84.85% | 95.24% | 0.8974 | 147 |
| FUZZING | 97.62% | 89.13% | 0.9318 | 46 |
| INJECTION | 100.00% | 96.30% | 0.9811 | 27 |
| EXPLOITATION | 100.00% | 100.00% | 1.0000 | 2 |

## Table 4: 5-Fold Session-Grouped Cross-Validation (5 Folds, Mean ± SD)

| Model | Accuracy (%) | Macro-F1 | Benign FPR (%) |
| :--- | :---: | :---: | :---: |
| `T1_stateless_LR` | 93.96 ± 2.14 | 0.9206 ± 0.0233 | 8.27 ± 2.70 |
| `T1_stateless_RF` | 94.18 ± 2.10 | 0.9438 ± 0.0115 | 7.50 ± 3.02 |
| `T1_stateless_TFIDF_LR` | 92.50 ± 1.94 | 0.8243 ± 0.0142 | 8.69 ± 2.54 |
| `T1_stateless_XGB` | 94.17 ± 2.33 | 0.9510 ± 0.0197 | 7.35 ± 3.00 |
| `T2_windowed_XGB` | 93.76 ± 1.83 | 0.9494 ± 0.0129 | 6.33 ± 1.95 |
| `T4_hierarchical_lowFPR` | 92.32 ± 1.75 | 0.9334 ± 0.0189 | 6.60 ± 4.05 |
| `T3_causal_LSTM` | 87.13 ± 2.32 | 0.7294 ± 0.0532 | 10.22 ± 2.28 |
| `T3_ensemble_XGB_LSTM` | 93.51 ± 1.39 | 0.9465 ± 0.0102 | 7.08 ± 2.30 |
| `T3_causal_GRU` | 90.13 ± 1.30 | 0.8148 ± 0.0681 | 9.95 ± 2.40 |
| `T3_causal_TCN` | 87.84 ± 2.62 | 0.7556 ± 0.0414 | 9.64 ± 3.10 |
| `T4_multitask_causal_GRU` | 89.94 ± 1.71 | 0.7398 ± 0.0512 | 9.73 ± 2.57 |

## Table 5: Full-Pipeline Artifact Ablation (Held-Out Split, `T2_windowed_XGB`)

| Feature Configuration | Accuracy | Macro-F1 | Benign FPR | ROC-AUC |
| :--- | :---: | :---: | :---: | :---: |
| Clean default (no auth/cookie/identity/position) | 93.98% | 0.9524 | 7.67% | 0.9781 |
| `with_auth_headers` | 93.83% | 0.9483 | 7.45% | 0.9781 |
| `with_identity_and_auth` | 94.59% | 0.9557 | 7.00% | 0.9790 |
| `with_position_and_headers` | 94.14% | 0.9533 | 7.67% | 0.9775 |
| `no_timing` | 94.14% | 0.9500 | 7.22% | 0.9778 |

## Table 6: Anti-Circularity, Label Quality & Archived MongoDB Comparison

| Setting | Model | Accuracy | Macro-F1 | MCC | Benign FPR | ROC-AUC | Recall @ 5% FPR |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Request-level labels | `xgb_full_clean` | 93.98% | 0.9524 | 0.8890 | 7.67% | 0.9781 | 89.19% |
| Request-level labels | `xgb_non_circular_windowed` | 92.93% | 0.9493 | 0.8686 | 8.80% | 0.9760 | 91.89% |
| Request-level labels | `xgb_non_circular_stateless` | 93.38% | 0.9537 | 0.8795 | 9.03% | 0.9751 | 80.63% |
| Request-level labels | `tfidf_char_ngram_raw_text` | 94.74% | 0.9178 | 0.9023 | 7.00% | 0.9753 | 75.23% |
| File-level labels (legacy noisy) | `xgb_full_clean` | 72.33% | 0.7233 | 0.6174 | 65.93% | 0.7543 | 30.94% |
| File-level labels (legacy noisy) | `xgb_non_circular_windowed` | 70.08% | 0.6954 | 0.5875 | 65.19% | 0.7687 | 30.00% |
| File-level labels (legacy noisy) | `tfidf_char_ngram_raw_text` | 57.74% | 0.5708 | 0.4137 | 69.63% | 0.5999 | 21.51% |
| MongoDB legacy (59 uniq. GETs) | `xgb_clean_on_mongodb_file_labels` | 95.41% | 0.3672 | 0.8365 | 1.27% | 0.9957 | 96.73% |
| MongoDB legacy (59 uniq. GETs) | `xgb_non_circular_on_mongodb_file_labels` | 92.36% | 0.3482 | 0.7486 | 3.81% | 0.9909 | 93.79% |

## Table 7: Leave-One-Source-Out Generalization

| Held-Out Source | Model | Test n | Accuracy | Macro-F1 | Benign FPR | ROC-AUC |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `test_on_burp_sqlrequests` | `T1_stateless_XGB` | 2807 | 79.16% | 0.6950 | 31.04% | 0.9510 |
| `test_on_burp_sqlrequests` | `T2_windowed_XGB` | 2807 | 77.31% | 0.6434 | 32.24% | 0.9508 |
| `test_on_burp_sqlrequests` | `T4_hierarchical_lowFPR` | 2807 | 72.64% | 0.5681 | 39.23% | 0.9412 |
| `test_on_burp_stage_extra` | `T1_stateless_XGB` | 174 | 78.74% | 0.8113 | 3.80% | 0.9558 |
| `test_on_burp_stage_extra` | `T2_windowed_XGB` | 174 | 78.74% | 0.8102 | 3.80% | 0.9504 |
| `test_on_burp_stage_extra` | `T4_hierarchical_lowFPR` | 174 | 79.31% | 0.7900 | 8.86% | 0.9655 |
| `test_on_live_augmentor` | `T1_stateless_XGB` | 1238 | 88.69% | 0.6760 | 1.61% | 0.9375 |
| `test_on_live_augmentor` | `T2_windowed_XGB` | 1238 | 88.37% | 0.6729 | 1.61% | 0.9708 |
| `test_on_live_augmentor` | `T4_hierarchical_lowFPR` | 1238 | 88.29% | 0.6622 | 6.46% | 0.9816 |

## Table 8: Task B Next-Distinct-Stage Forecasting (n = 219 Real Phase Transitions)

| Method | Top-1 Accuracy |
| :--- | :---: |
| Uniform random | 25.00% |
| Naive (+1 stage) | 41.10% |
| Global most-common | 45.21% |
| Empirical prior (predicted stage) | 81.28% |
| Empirical prior (oracle true stage) | 83.56% |
| **Proposed `T4_multitask_causal_GRU`** | **87.21%** (exact McNemar vs. emp. prior: p = 0.0010, 14 vs. 1) |

## Table 9: External Cross-Application Benchmark — CSIC 2010 (Deduplicated: n_train = 24,090, n_test = 10,325)

| Model (Request-Only, No Response Features) | Accuracy | Binary F1 | MCC | Benign FPR | ROC-AUC | PR-AUC | Recall @ 5% FPR |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `T1_request_only_LR` | 76.59% | 0.7089 | 0.5404 | 9.87% | 0.8149 | 0.8366 | 42.09% |
| `T1_request_only_RF` | 82.05% | 0.7753 | 0.6581 | 4.23% | 0.8985 | 0.9101 | 67.63% |
| `T1_request_only_XGB` | 82.61% | 0.7823 | 0.6697 | 3.76% | 0.9013 | 0.9133 | 68.25% |
| `T1_raw_text_TFIDF_LR` | 96.13% | 0.9570 | 0.9238 | 0.64% | 0.9936 | 0.9938 | 97.22% |
