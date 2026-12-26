# Real 46-Feature Online Latency & False-Positive Error Analysis

> Auto-generated from the exact held-out split (`n = 749`, 25 sessions) with zero fabricated samples.

## 1. Single-Threaded Online CPU Latency (5 Passes × 749 Requests = 3,745 Timed Calls)

| Pipeline Stage | Median (ms/req) | Mean (ms/req) | p95 (ms/req) | p99 (ms/req) | Throughput (req/s) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Feature extraction only (46 causal features) | 0.0520 | 0.0602 | 0.1027 | 0.1646 | 16,610.8 |
| Extract 46 + `T2_windowed_XGB` | 0.5514 | 0.6135 | 1.0005 | 1.5049 | 1,630.0 |
| Extract 46 + `T4_hierarchical_lowFPR` | 0.9696 | 1.0802 | 1.6984 | 2.5410 | 925.8 |

*(Excludes TLS termination and reverse-proxy network I/O.)*

## 2. Benign False-Positive Root-Cause Breakdown (Holdout, `n_benign = 461`)

| Metric | `T2_windowed_XGB` | `T4_hierarchical_lowFPR` |
| :--- | :---: | :---: |
| Total benign FPs (FPR) | 49 (10.63%) | 38 (8.24%) |
| Inside **benign-only** sessions (164 reqs) | 42 (25.61%) | 35 (21.34%) |
| Background normal inside **attack** sessions (297 reqs) | 7 (2.36%) | 3 (1.01%) |
| FPs immediately following an attack request | 4 | 2 |
| By predicted stage | `{'RECON': 24, 'FUZZING': 21, 'INJECTION': 4}` | `{'RECON': 19, 'FUZZING': 18, 'INJECTION': 1}` |
| By endpoint bucket | `{'other_api_or_page': 18, 'catalog_or_reviews': 10, 'commerce_state': 9, 'admin_or_config': 8, 'auth_or_users': 3, 'search': 1}` | `{'other_api_or_page': 15, 'catalog_or_reviews': 8, 'commerce_state': 7, 'admin_or_config': 5, 'auth_or_users': 3}` |
| By HTTP status class | `{'3xx': 23, '2xx': 23, '4xx': 3}` | `{'2xx': 20, '3xx': 17, '4xx': 1}` |
| By capture source | `{'burp_sqlrequests': 43, 'live_augmentor': 4, 'burp_stage_extra': 2}` | `{'burp_sqlrequests': 35, 'burp_stage_extra': 2, 'live_augmentor': 1}` |

### Top FP Endpoints (`T4_hierarchical_lowFPR`)
- `GET /rest/user/whoami`: **12** FPs
- `GET /rest/admin/application-configuration`: **4** FPs
- `POST /api/BasketItems/`: **4** FPs
- `GET /api/Products/35`: **3** FPs
- `POST /rest/user/login`: **2** FPs
- `PUT /api/BasketItems/12`: **2** FPs
- `GET /rest/admin/application-version`: **1** FPs
- `GET /api/Products/21`: **1** FPs
- `GET /api/Products/4`: **1** FPs
- `POST /api/Users/`: **1** FPs

### Top FP Endpoints (`T2_windowed_XGB`)
- `GET /rest/user/whoami`: **12** FPs
- `GET /rest/admin/application-configuration`: **6** FPs
- `GET /api/Products/35`: **4** FPs
- `POST /api/BasketItems/`: **4** FPs
- `GET /api/Challenges/`: **2** FPs
- `GET /rest/admin/application-version`: **2** FPs
- `GET /api/Products/21`: **2** FPs
- `POST /rest/user/login`: **2** FPs
- `PUT /api/BasketItems/12`: **2** FPs
- `GET /api/Products/4`: **1** FPs

## 3. Session-Level `k-of-5` Persistence Alerting Sweep (Severity ≥ WARNING, 20 Attack / 5 Benign-Only Sessions)

| Model | Rule | Benign Session FAR | Attack Session TPR |
| :--- | :---: | :---: | :---: |
| `T2_windowed_XGB` | `k=1` of `5` | 2/5 (40.0%) | 15/20 (75.0%) |
| `T2_windowed_XGB` | `k=2` of `5` | 2/5 (40.0%) | 14/20 (70.0%) |
| `T2_windowed_XGB` | `k=3` of `5` | 2/5 (40.0%) | 14/20 (70.0%) |
| `T4_hierarchical_lowFPR` | `k=1` of `5` | 2/5 (40.0%) | 15/20 (75.0%) |
| `T4_hierarchical_lowFPR` | `k=2` of `5` | 2/5 (40.0%) | 13/20 (65.0%) |
| `T4_hierarchical_lowFPR` | `k=3` of `5` | 2/5 (40.0%) | 11/20 (55.0%) |
