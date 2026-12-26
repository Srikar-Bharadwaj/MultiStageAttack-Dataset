# Verified Publication Tables (Auto-Generated from `results_combined/`)

> **Zero manual edits:** Every value below is read directly from the verified JSON outputs.
> **Data provenance:** All captures originate from real Burp Suite exports, live loopback HTTP recordings, and the public CSIC 2010 benchmark.

## Table 1: Combined Local Corpus vs. Archived Legacy MongoDB Export

| Corpus | Sessions | Total Requests | Unique Tuples | Reuse Ratio | Benign-Only Sessions | Telemetry Dropped |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Primary Combined Real Corpus** (`SQLrequests` + `Stage_2..4` + `live_augmentor`) | 151 | 4,219 | 908 | 4.65x | 26 (17.22%) | 71 |
| Archived MongoDB Export (`generated_http_sessions.json`, 100% GET) | 500 | 11,853 | 59 | 200.9x | 36 (7.2%) | N/A |

### Table 1b: Per-Stage Breakdown & Header Association (Primary Combined Corpus)

| Stage | Requests (%) | Unique | Reuse | Auth Header (%) | SQLi/XSS Sig. (%) | Confirmed Exploit (%) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| NORMAL | 2,449 (58.0%) | 642 | 3.81x | 27.7% | 0.0% | 0.0% |
| RECON | 839 (19.9%) | 58 | 14.47x | 25.3% | 0.0% | 0.0% |
| FUZZING | 328 (7.8%) | 141 | 2.33x | 18.9% | 0.0% | 0.0% |
| INJECTION | 591 (14.0%) | 98 | 6.03x | 2.4% | 100.0% | 0.0% |
| EXPLOITATION | 12 (0.3%) | 4 | 3.0x | 0.0% | 100.0% | 100.0% |

*Header Cramér's V vs. `request_stage`:* `has_auth_header` = **0.208**, `has_cookie` = **0.3071**, `has_x_user_email` = **0.2114** (all excluded by default from the clean 46-feature configuration).

## Table 2: Controlled 4-Tier Context Ladder (Held-Out Split, n = 749, 46 Artifact-Free Features)

| Model | Accuracy | Macro-F1 | MCC | Benign FPR | ROC-AUC | PR-AUC | Recall @ 5% FPR | ECE |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `T1_stateless_LR` | 84.38% | 0.8489 | 0.7625 | 21.04% | 0.9429 | 0.8946 | 47.57% | 0.1040 |
| `T1_stateless_RF` | 86.52% | 0.8732 | 0.7761 | 14.32% | 0.9351 | 0.8782 | 52.78% | 0.0724 |
| `T1_stateless_TFIDF_LR` | 85.85% | 0.7353 | 0.7667 | 14.53% | 0.9368 | 0.8826 | 55.90% | 0.0387 |
| `T1_stateless_XGB` | 86.52% | 0.8751 | 0.7756 | 14.32% | 0.9359 | 0.8776 | 45.83% | 0.0296 |
| `T2_windowed_XGB` | 91.59% | 0.9159 | 0.8617 | 10.63% | 0.9715 | 0.9397 | 78.12% | 0.0277 |
| `T4_hierarchical_lowFPR` | 92.39% | 0.9223 | 0.8706 | 8.24% | 0.9718 | 0.9463 | 75.35% | 0.0229 |
| `T3_causal_LSTM` | 86.65% | 0.7352 | 0.7669 | 9.54% | 0.9517 | 0.9117 | 65.28% | 0.1158 |
| `T3_ensemble_XGB_LSTM` | 91.32% | 0.9141 | 0.8588 | 11.28% | 0.9782 | 0.9629 | 86.11% | 0.0220 |
| `T3_causal_GRU` | 86.65% | 0.7343 | 0.7764 | 11.93% | 0.9493 | 0.9035 | 57.29% | 0.0726 |
| `T3_causal_TCN` | 86.25% | 0.7713 | 0.7680 | 11.93% | 0.9554 | 0.9158 | 68.06% | 0.0332 |
| `T4_multitask_causal_GRU` | 87.18% | 0.7657 | 0.7865 | 12.58% | 0.9552 | 0.9188 | 72.22% | 0.0612 |

### Paired Session-Clustered Bootstrap Differences (1,000 Resamples)

| Comparison | Diff (Accuracy) | 95% CI | p-value |
| :--- | :---: | :---: | :---: |
| `T2_windowed_vs_T1_stateless_XGB` | +5.07 pp | [+0.83, +8.53] | 0.0140 |
| `T4_multitask_vs_T1_stateless_XGB` | +0.67 pp | [-6.35, +5.74] | 0.9020 |
| `T3_ensemble_vs_T2_windowed_XGB` | -0.27 pp | [-1.34, +1.07] | 0.6880 |

## Table 3: Per-Class Performance (`T4_hierarchical_lowFPR` on Held-Out Split)

| Stage | Precision | Recall | F1-Score | Test Support |
| :--- | :---: | :---: | :---: | :---: |
| NORMAL | 96.36% | 91.76% | 0.9400 | 461 |
| RECON | 85.99% | 97.83% | 0.9153 | 138 |
| FUZZING | 75.68% | 90.32% | 0.8235 | 62 |
| INJECTION | 98.70% | 88.37% | 0.9325 | 86 |
| EXPLOITATION | 100.00% | 100.00% | 1.0000 | 2 |

## Table 4: 5-Fold Session-Grouped Cross-Validation (5 Folds, Mean ± SD)

| Model | Accuracy (%) | Macro-F1 | Benign FPR (%) |
| :--- | :---: | :---: | :---: |
| `T1_stateless_LR` | 82.54 ± 5.68 | 0.8228 ± 0.0577 | 21.60 ± 4.40 |
| `T1_stateless_RF` | 86.12 ± 3.74 | 0.8642 ± 0.0427 | 13.39 ± 3.06 |
| `T1_stateless_TFIDF_LR` | 83.02 ± 5.17 | 0.7835 ± 0.0678 | 15.44 ± 5.17 |
| `T1_stateless_XGB` | 86.02 ± 4.29 | 0.8597 ± 0.0462 | 13.84 ± 3.90 |
| `T2_windowed_XGB` | 88.80 ± 2.93 | 0.8933 ± 0.0403 | 10.63 ± 2.27 |
| `T4_hierarchical_lowFPR` | 84.83 ± 2.61 | 0.8318 ± 0.0389 | 5.66 ± 1.67 |
| `T3_causal_LSTM` | 79.72 ± 1.68 | 0.6886 ± 0.0563 | 16.29 ± 5.11 |
| `T3_ensemble_XGB_LSTM` | 88.96 ± 1.76 | 0.8933 ± 0.0270 | 10.45 ± 1.95 |
| `T3_causal_GRU` | 82.18 ± 3.82 | 0.7519 ± 0.0350 | 16.48 ± 4.06 |
| `T3_causal_TCN` | 80.71 ± 2.96 | 0.6556 ± 0.0957 | 15.23 ± 3.86 |
| `T4_multitask_causal_GRU` | 82.45 ± 4.00 | 0.7264 ± 0.0384 | 15.42 ± 4.10 |

## Table 5: Full-Pipeline Artifact Ablation (Held-Out Split, `T2_windowed_XGB`)

| Feature Configuration | Accuracy | Macro-F1 | Benign FPR | ROC-AUC |
| :--- | :---: | :---: | :---: | :---: |
| Clean default (no auth/cookie/identity/position) | 91.59% | 0.9159 | 10.63% | 0.9715 |
| `with_auth_headers` | 91.72% | 0.9180 | 11.06% | 0.9720 |
| `with_identity_and_auth` | 92.39% | 0.9230 | 10.20% | 0.9723 |
| `with_position_and_headers` | 91.72% | 0.9200 | 11.71% | 0.9717 |
| `no_timing` | 91.86% | 0.9174 | 10.63% | 0.9705 |

## Table 6: Anti-Circularity, Label Quality & Archived MongoDB Comparison

| Setting | Model | Accuracy | Macro-F1 | MCC | Benign FPR | ROC-AUC | Recall @ 5% FPR |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Request-level labels | `xgb_full_clean` | 91.59% | 0.9159 | 0.8617 | 10.63% | 0.9715 | 78.12% |
| Request-level labels | `xgb_non_circular_windowed` | 89.85% | 0.9032 | 0.8326 | 12.15% | 0.9572 | 73.96% |
| Request-level labels | `xgb_non_circular_stateless` | 84.65% | 0.8595 | 0.7462 | 16.27% | 0.9253 | 44.10% |
| Request-level labels | `tfidf_char_ngram_raw_text` | 85.85% | 0.7353 | 0.7667 | 14.53% | 0.9368 | 55.90% |
| File-level labels (legacy noisy) | `xgb_full_clean` | 77.97% | 0.7122 | 0.6891 | 68.15% | 0.8020 | 31.76% |
| File-level labels (legacy noisy) | `xgb_non_circular_windowed` | 78.24% | 0.7133 | 0.6941 | 68.89% | 0.7983 | 28.99% |
| File-level labels (legacy noisy) | `tfidf_char_ngram_raw_text` | 55.14% | 0.5029 | 0.3914 | 70.37% | 0.6195 | 21.34% |
| MongoDB legacy (59 uniq. GETs) | `xgb_clean_on_mongodb_file_labels` | 95.41% | 0.3672 | 0.8365 | 1.27% | 0.9957 | 96.73% |
| MongoDB legacy (59 uniq. GETs) | `xgb_non_circular_on_mongodb_file_labels` | 92.36% | 0.3482 | 0.7486 | 3.81% | 0.9909 | 93.79% |

## Table 7: Leave-One-Source-Out Generalization

| Held-Out Source | Model | Test n | Accuracy | Macro-F1 | Benign FPR | ROC-AUC |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `test_on_burp_sqlrequests` | `T1_stateless_XGB` | 2807 | 75.63% | 0.5215 | 25.04% | 0.8863 |
| `test_on_burp_sqlrequests` | `T2_windowed_XGB` | 2807 | 75.28% | 0.5770 | 24.93% | 0.8710 |
| `test_on_burp_sqlrequests` | `T4_hierarchical_lowFPR` | 2807 | 70.93% | 0.5285 | 4.81% | 0.8365 |
| `test_on_burp_stage_extra` | `T1_stateless_XGB` | 174 | 86.21% | 0.8264 | 8.51% | 0.9510 |
| `test_on_burp_stage_extra` | `T2_windowed_XGB` | 174 | 86.78% | 0.8336 | 8.51% | 0.9573 |
| `test_on_burp_stage_extra` | `T4_hierarchical_lowFPR` | 174 | 71.84% | 0.6970 | 14.89% | 0.9059 |
| `test_on_live_augmentor` | `T1_stateless_XGB` | 1238 | 73.91% | 0.5435 | 6.14% | 0.8490 |
| `test_on_live_augmentor` | `T2_windowed_XGB` | 1238 | 74.64% | 0.5403 | 6.14% | 0.8121 |
| `test_on_live_augmentor` | `T4_hierarchical_lowFPR` | 1238 | 75.77% | 0.5331 | 1.67% | 0.8099 |

## Table 8: Task B Next-Distinct-Stage Forecasting (n = 234 Real Phase Transitions)

| Method | Top-1 Accuracy |
| :--- | :---: |
| Uniform random | 25.00% |
| Naive (+1 stage) | 39.32% |
| Global most-common | 41.03% |
| Empirical prior (predicted stage) | 68.38% |
| Empirical prior (oracle true stage) | 72.65% |
| **Proposed `T4_multitask_causal_GRU`** | **82.91%** (exact McNemar vs. emp. prior: p < 0.0001, 39 vs. 5) |

## Table 9: External Cross-Application Benchmark — CSIC 2010 (Deduplicated: n_train = 24,090, n_test = 10,325)

| Model (Request-Only, No Response Features) | Accuracy | Binary F1 | MCC | Benign FPR | ROC-AUC | PR-AUC | Recall @ 5% FPR |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `T1_request_only_LR` | 76.59% | 0.7089 | 0.5404 | 9.87% | 0.8149 | 0.8366 | 42.09% |
| `T1_request_only_RF` | 82.05% | 0.7753 | 0.6581 | 4.23% | 0.8985 | 0.9101 | 67.63% |
| `T1_request_only_XGB` | 82.61% | 0.7823 | 0.6697 | 3.76% | 0.9013 | 0.9133 | 68.25% |
| `T1_raw_text_TFIDF_LR` | 96.13% | 0.9570 | 0.9238 | 0.64% | 0.9936 | 0.9938 | 97.22% |
