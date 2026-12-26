# Feature Importance, FPR Operating Curve & Path-Heuristic Diagnostic

> Auto-generated from `data_combined/all_sessions.jsonl` (exact Table 2 holdout ordering, seed `42`).

## 1. Top 15 `T2_windowed_XGB` Gain Features (9 Causal Context Features Share: **8.74%**)

| Rank | Feature | Type | Normalized Gain (%) |
| :---: | :--- | :---: | :---: |
| 1 | `comment_or_semi_count_log` | Request/Resp | 17.50% |
| 2 | `recon_path_hint` | Request/Resp | 12.70% |
| 3 | `quote_count_log` | Request/Resp | 6.62% |
| 4 | `pct_encoded_ratio` | Request/Resp | 5.81% |
| 5 | `is_post` | Request/Resp | 4.28% |
| 6 | `status_4xx` | Request/Resp | 4.08% |
| 7 | `attack_pressure` | Context | 4.01% |
| 8 | `is_get` | Request/Resp | 3.87% |
| 9 | `log_query_len` | Request/Resp | 3.19% |
| 10 | `admin_path` | Request/Resp | 3.08% |
| 11 | `sqli_sig_frac` | Request/Resp | 2.72% |
| 12 | `special_char_ratio` | Request/Resp | 2.40% |
| 13 | `is_json_resp` | Request/Resp | 2.10% |
| 14 | `numeric_query` | Request/Resp | 1.85% |
| 15 | `query_param_count` | Request/Resp | 1.79% |

## 2. `T4_hierarchical_lowFPR` Calibration Curve (Validation Target FPR → Unseen Performance)

### Held-Out Split (`n = 749`)
| Target Val FPR | Threshold τ | Accuracy | Macro-F1 | MCC | Benign FPR | Binary Attack TPR |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| 1% | 0.8833 | 86.92% | 0.8744 | 0.7633 | 4.56% | 73.96% |
| 2% | 0.8208 | 87.72% | 0.8834 | 0.7787 | 5.86% | 78.47% |
| 5% | 0.6656 | 92.39% | 0.9223 | 0.8706 | 8.24% | 94.44% |
| 10% | 0.4629 | 91.32% | 0.9126 | 0.8565 | 10.63% | 95.83% |

### 5-Fold Session-Grouped CV (Mean ± SD)
| Target Val FPR | CV Accuracy (%) | CV Macro-F1 | CV Benign FPR (%) | CV Binary Attack TPR (%) |
| :---: | :---: | :---: | :---: | :---: |
| 1% | 81.17 ± 3.25 | 0.7685 ± 0.0474 | 1.32 ± 0.30 | 59.43 ± 8.36 |
| 2% | 82.84 ± 3.60 | 0.7974 ± 0.0547 | 2.29 ± 0.85 | 65.29 ± 9.37 |
| 5% | 84.83 ± 2.61 | 0.8318 ± 0.0389 | 5.66 ± 1.67 | 74.94 ± 7.23 |
| 10% | 87.25 ± 3.16 | 0.8689 ± 0.0316 | 11.38 ± 4.48 | 89.27 ± 8.84 |

## 3. Path-Heuristic Diagnostic (Dropping `recon_path_hint` & `admin_path`)

| Model | Features | Accuracy | Macro-F1 | Benign FPR | `/rest/user/whoami` FPs |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `T2_windowed_XGB` (clean 46) | 46 | 91.59% | 0.9159 | 10.63% | 12/16 |
| Without `recon_path_hint`, `admin_path` | 44 | 90.92% | 0.9125 | 10.63% | 11/16 |
