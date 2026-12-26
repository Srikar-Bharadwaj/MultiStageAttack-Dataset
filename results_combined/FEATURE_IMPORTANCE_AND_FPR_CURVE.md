# Feature Importance, FPR Operating Curve & Path-Heuristic Diagnostic

> Auto-generated from `data_combined/all_sessions.jsonl` (exact Table 2 holdout ordering, seed `42`).

## 1. Top 15 `T2_windowed_XGB` Gain Features (9 Causal Context Features Share: **19.35%**)

| Rank | Feature | Type | Normalized Gain (%) |
| :---: | :--- | :---: | :---: |
| 1 | `attack_pressure` | Context | 16.64% |
| 2 | `recon_path_hint` | Request/Resp | 13.90% |
| 3 | `admin_path` | Request/Resp | 6.88% |
| 4 | `status_5xx` | Request/Resp | 4.36% |
| 5 | `comment_or_semi_count_log` | Request/Resp | 4.08% |
| 6 | `has_stack_trace` | Request/Resp | 3.77% |
| 7 | `special_char_ratio` | Request/Resp | 3.63% |
| 8 | `boundary_value` | Request/Resp | 3.56% |
| 9 | `max_param_val_len_log` | Request/Resp | 3.47% |
| 10 | `is_post` | Request/Resp | 2.85% |
| 11 | `payload_entropy` | Request/Resp | 2.83% |
| 12 | `xss_sig_frac` | Request/Resp | 2.49% |
| 13 | `status_3xx` | Request/Resp | 2.45% |
| 14 | `sqli_sig_frac` | Request/Resp | 2.12% |
| 15 | `pct_encoded_ratio` | Request/Resp | 2.09% |

## 2. `T4_hierarchical_lowFPR` Calibration Curve (Validation Target FPR → Unseen Performance)

### Held-Out Split (`n = 665`)
| Target Val FPR | Threshold τ | Accuracy | Macro-F1 | MCC | Benign FPR | Binary Attack TPR |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| 1% | 0.9095 | 90.53% | 0.9150 | 0.8056 | 3.84% | 81.08% |
| 2% | 0.7786 | 92.63% | 0.9355 | 0.8512 | 4.29% | 88.29% |
| 5% | 0.6512 | 94.74% | 0.9550 | 0.8976 | 4.97% | 95.95% |
| 10% | 0.1983 | 93.08% | 0.8987 | 0.8752 | 9.03% | 99.55% |

### 5-Fold Session-Grouped CV (Mean ± SD)
| Target Val FPR | CV Accuracy (%) | CV Macro-F1 | CV Benign FPR (%) | CV Binary Attack TPR (%) |
| :---: | :---: | :---: | :---: | :---: |
| 1% | 90.30 ± 3.29 | 0.8740 ± 0.0680 | 1.82 ± 1.17 | 76.49 ± 8.80 |
| 2% | 91.09 ± 2.58 | 0.8939 ± 0.0500 | 3.10 ± 1.70 | 81.03 ± 8.68 |
| 5% | 92.32 ± 1.75 | 0.9334 ± 0.0189 | 6.60 ± 4.05 | 90.95 ± 7.35 |
| 10% | 92.40 ± 2.66 | 0.9301 ± 0.0295 | 10.36 ± 4.42 | 97.86 ± 1.46 |

## 3. Path-Heuristic Diagnostic (Dropping `recon_path_hint` & `admin_path`)

| Model | Features | Accuracy | Macro-F1 | Benign FPR | `/rest/user/whoami` FPs |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `T2_windowed_XGB` (clean 46) | 46 | 93.98% | 0.9524 | 7.67% | 12/16 |
| Without `recon_path_hint`, `admin_path` | 44 | 93.68% | 0.9566 | 8.13% | 12/16 |
