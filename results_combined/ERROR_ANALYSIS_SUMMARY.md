# Real 46-Feature Online Latency & False-Positive Error Analysis

> Auto-generated from the exact held-out split (`n = 665`, 23 sessions) with zero fabricated samples.

## 1. Single-Threaded Online CPU Latency (5 Passes × 665 Requests = 3,325 Timed Calls)

| Pipeline Stage | Median (ms/req) | Mean (ms/req) | p95 (ms/req) | p99 (ms/req) | Throughput (req/s) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Feature extraction only (46 causal features) | 0.0939 | 0.1084 | 0.2187 | 0.3134 | 9,224.8 |
| Extract 46 + `T2_windowed_XGB` | 1.1182 | 1.2146 | 2.2607 | 2.9004 | 823.3 |
| Extract 46 + `T4_hierarchical_lowFPR` | 2.0826 | 2.2816 | 4.0858 | 5.7192 | 438.3 |

*(Excludes TLS termination and reverse-proxy network I/O.)*

## 2. Benign False-Positive Root-Cause Breakdown (Holdout, `n_benign = 443`)

| Metric | `T2_windowed_XGB` | `T4_hierarchical_lowFPR` |
| :--- | :---: | :---: |
| Total benign FPs (FPR) | 34 (7.67%) | 22 (4.97%) |
| Inside **benign-only** sessions (164 reqs) | 23 (14.02%) | 14 (8.54%) |
| Background normal inside **attack** sessions (279 reqs) | 11 (3.94%) | 8 (2.87%) |
| FPs immediately following an attack request | 4 | 2 |
| By predicted stage | `{'RECON': 30, 'FUZZING': 4}` | `{'RECON': 21, 'FUZZING': 1}` |
| By endpoint bucket | `{'other_api_or_page': 15, 'admin_or_config': 9, 'socket_polling': 6, 'search': 2, 'auth_or_users': 2}` | `{'other_api_or_page': 11, 'socket_polling': 6, 'admin_or_config': 4, 'search': 1}` |
| By HTTP status class | `{'3xx': 20, '2xx': 11, '4xx': 2, '0xx': 1}` | `{'3xx': 13, '2xx': 8, '0xx': 1}` |
| By capture source | `{'burp_sqlrequests': 31, 'burp_stage_extra': 2, 'live_augmentor': 1}` | `{'burp_sqlrequests': 22}` |

### Top FP Endpoints (`T4_hierarchical_lowFPR`)
- `GET /rest/user/whoami`: **10** FPs
- `GET /.env/socket.io/`: **6** FPs
- `GET /rest/admin/application-configuration`: **4** FPs
- `GET /.env`: **1** FPs
- `GET /rest/products/search`: **1** FPs

### Top FP Endpoints (`T2_windowed_XGB`)
- `GET /rest/user/whoami`: **12** FPs
- `GET /rest/admin/application-configuration`: **7** FPs
- `GET /.env/socket.io/`: **6** FPs
- `GET /api/Challenges/`: **2** FPs
- `GET /rest/admin/application-version`: **2** FPs
- `GET /rest/products/search`: **2** FPs
- `PUT /api/Users/2`: **2** FPs
- `GET /.env`: **1** FPs

## 3. Session-Level `k-of-5` Persistence Alerting Sweep (Severity ≥ WARNING, 18 Attack / 5 Benign-Only Sessions)

| Model | Rule | Benign Session FAR | Attack Session TPR |
| :--- | :---: | :---: | :---: |
| `T2_windowed_XGB` | `k=1` of `5` | 0/5 (0.0%) | 11/18 (61.1%) |
| `T2_windowed_XGB` | `k=2` of `5` | 0/5 (0.0%) | 9/18 (50.0%) |
| `T2_windowed_XGB` | `k=3` of `5` | 0/5 (0.0%) | 8/18 (44.4%) |
| `T4_hierarchical_lowFPR` | `k=1` of `5` | 0/5 (0.0%) | 10/18 (55.6%) |
| `T4_hierarchical_lowFPR` | `k=2` of `5` | 0/5 (0.0%) | 8/18 (44.4%) |
| `T4_hierarchical_lowFPR` | `k=3` of `5` | 0/5 (0.0%) | 7/18 (38.9%) |
