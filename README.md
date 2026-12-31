# CONTEXT-AWARE DETECTION OF MULTI-STAGE WEB INJECTION ATTACKS USING SEQUENTIAL HTTP ANALYSIS

This **public repository** contains the **blind-audit-cleaned** primary dataset, forensic audit reports, deterministic splits, verified experimental outputs, 300-DPI figures, offline blinded reviewer tool, and reproducible Python pipeline accompanying the manuscript:

> **"Context-Aware Detection of Multi-Stage Web Injection Attacks Using Strictly Causal Sequential HTTP Analysis"**  
> Koustav Mitra, Ganesh Khekare\*, Murikipudi Bharadwaj, and Rokalla Sanjay  
> School of Computer Science and Engineering, Vellore Institute of Technology (VIT), Vellore, Tamil Nadu, India

---

## Key Methodological Upgrades & Blinded Human-Audit Findings

1. **No Markov block stitching:** Unifies three un-stitched, real local OWASP Juice Shop (`v20.2.0`, `127.0.0.1:9000`) capture sources (`151` sessions; `4,219` transactions; `908` unique tuples; `4.65×` reuse).
2. **Telemetry & credential hygiene:** **71 leaked external browser telemetry requests** were detected and stripped from legacy Burp Suite exports. All `Authorization`, `Cookie`, `Set-Cookie`, `X-Auth-Token`, JWTs, and password fields are redacted (`[REDACTED]`).
3. **Blinded single-author human audit caught two real rubric bugs (`n = 300`):** One author independently annotated 300 stratified blinded transactions (`v3_pipeline/kappa_kit/annotator_1_sheet.csv`; zero pre-filled labels, automated tags hidden; see [`HUMAN_AUDIT_FINDINGS.md`](v3_pipeline/kappa_kit/HUMAN_AUDIT_FINDINGS.md)). Initial comparison yielded `39.33%` exact agreement (`κ = 0.1850`, `QWK = 0.4211`) and immediately uncovered:
   - **Post-login `X-User-Email` echo contamination:** OWASP Juice Shop echoes the authenticated email string (`admin@juice-sh.op'--`) on subsequent benign GET/POSTs; scanning `X-User-Email` had falsely stamped **335/591 (56.7%)** pre-fix `INJECTION` labels!
   - **Naive JSON/date regex defects:** Matched `{`, `}`, `"` inside valid JSON commerce POST bodies and `%20` concatenated with year digits (`?d=Thu%20Sep%2003%202026` → `202026`) as `FUZZING`.
   - **After objective repair** (regression-locked in `tests/test_phase1_pipeline.py`), re-scoring the **exact same 300 untouched human labels** lifted ordinal **QWK from `0.4211 → 0.7046`** (`[0.6144, 0.7703]`; unweighted `κ = 0.2498`, `[0.1590, 0.3322]`; `49.33%` exact) and cut **`INJECTION → NORMAL` errors from `30 → 0`** (`31/32` exact) and **`FUZZING → NORMAL` from `26 → 4`**.
4. **Artifact-free causal features:** All primary models exclude `has_auth_header`, `has_cookie`, `has_x_user_email` (Cramér's V = `0.3800`!), and `log_request_index`. Full-pipeline ablations show ≤ `+0.61 pp` shift when re-added.
5. **Anti-circularity & external validation:** Dropping 10 rubric-overlapping features preserves **`92.93%` acc / `0.9493` Macro-F1 / `91.89%` Recall @ 5% FPR**. Request-only Tier-1 is validated on deduplicated **CSIC 2010** (`34,415` unique requests; `n_test = 10,325`).
6. **Template-repeated reference corpus audited separately:** Excluded from primary training (`59` unique GETs = `200.9×` reuse; `95.41%` acc vs. `0.3672` Macro-F1); summary audit metrics are recorded in [`data_combined/mongodb_legacy_audit.json`](data_combined/mongodb_legacy_audit.json).

---

## Primary Corpus Breakdown (Cleaned, `n = 4,219`, 151 Sessions, 29 Benign-Only)

| Stage | Name | Requests (%) | Unique Tuples | Reuse | Auth Header % | SQLi/XSS Sig. % | Confirmed Exploit % |
| :---: | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| 0 | `NORMAL` | 2,717 (64.4%) | 687 | 3.95× | 27.2% | 0.0% | 0.0% |
| 1 | `RECON` | 985 (23.4%) | 56 | 17.59× | 22.6% | 0.0% | 0.0% |
| 2 | `FUZZING` | 249 (5.9%) | 92 | 2.71× | 1.6% | 0.0% | 0.0% |
| 3 | `INJECTION` | 256 (6.1%) | 75 | 3.41× | 0.0% | 100.0% | 0.0% |
| 4 | `EXPLOITATION` | 12 (0.3%) | 4 | 3.00× | 0.0% | 100.0% | 100.0% |

> **Known Limitations (Disclosed Openly):**
> - **Stage 4 (`EXPLOITATION`) scarcity:** Only `12` verified rows (`4` unique; `2` in holdout test).
> - **Single-annotator blinded audit:** One author completed all 300 rows (`annotator_1_sheet.csv`). Independent second-annotator review (`annotator_2_sheet.csv`) remains future work and is not claimed here.
> - **Single-app sequential scope:** Sequential evaluation (`T2`–`T4`) uses OWASP Juice Shop (`Node.js/Express/SQLite`); CSIC 2010 validates request-only Tier-1. DVWA capture instructions are in `v3_pipeline/DVWA_CAPTURE_QUICKSTART.md`.

---

## Headline Verified Results (Post-Audit Cleaned Corpus)

| Setting / Model | Accuracy | Macro-F1 | Benign FPR | ROC-AUC | Recall @ 5% FPR |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Holdout (`n = 665`): `T1_stateless_XGB` | 93.68% | 0.9520 | 8.80% | 0.9726 | 70.27% |
| Holdout (`n = 665`): `T2_windowed_XGB` | 93.98% | 0.9524 | 7.67% | 0.9781 | 89.19% |
| Holdout (`n = 665`): `T3_ensemble_XGB_LSTM` | 93.98% | 0.9506 | 7.90% | **0.9821** | 90.99% |
| Holdout (`n = 665`): **`T4_hierarchical_lowFPR`** | **94.74%** | **0.9550** | **4.97%** | 0.9782 | **95.95%** |
| 5-Fold CV: `T1_stateless_XGB` | 94.17 ± 2.33% | 0.9510 ± 0.0197 | 7.35 ± 3.00% | — | — |
| 5-Fold CV: `T2_windowed_XGB` | 93.76 ± 1.83% | 0.9494 ± 0.0129 | **6.33 ± 1.95%** | — | — |
| 5-Fold CV: `T4_hierarchical_lowFPR` (5% target) | 92.32 ± 1.75% | 0.9334 ± 0.0189 | 6.60 ± 4.05% | — | — |
| Anti-Circularity (`−10` rubric feat.): `XGB-W` | 92.93% | 0.9493 | 8.80% | 0.9760 | **91.89%** |
| External **CSIC 2010** (`n_test = 10,325`): `TF-IDF LR` | **96.13%** | **0.9609** | **0.64%** | **0.9936** | **97.22%** |

### Key Verified Diagnostics
- **Raw accuracy vs. low-FPR sensitivity:** Once ghost `X-User-Email` labels are removed, raw accuracy between `T1_stateless_XGB` (`93.68%`) and `T2_windowed_XGB` (`93.98%`) converges (`+0.30 pp`, `p = 0.78`), while causal session context delivers decisive gains in **Recall @ 5% FPR (`70.27% → 89.19%–95.95%`)** and ranks **`attack_pressure` #1 overall by XGBoost gain (`16.64%`; `19.35%` across 9 causal context features)**.
- **5-Fold CV `T4_hierarchical_lowFPR` Calibration Curve** (`results_combined/FEATURE_IMPORTANCE_AND_FPR_CURVE.md`):
  - Target `1%` → **`1.82% ± 1.17%` FPR** (`76.49% ± 8.80%` attack TPR, `90.30% ± 3.29%` acc)
  - Target `2%` → **`3.10% ± 1.70%` FPR** (`81.03% ± 8.68%` attack TPR, `91.09% ± 2.58%` acc)
  - Target `5%` → **`6.60% ± 4.05%` FPR** (`90.95% ± 7.35%` attack TPR, `92.32% ± 1.75%` acc)
  - Target `10%` → **`10.36% ± 4.42%` FPR** (`97.86% ± 1.46%` attack TPR, `92.40% ± 2.66%` acc)
- **Single-Threaded Online CPU Latency (46 features, 3,325 calls, excl. TLS/proxy I/O):** Extraction = **`0.0939 ms/req`** median (`9,224.8 req/s`); Extract + `T2_windowed_XGB` = **`1.1182 ms/req`** (`823.3 req/s/core`); Extract + `T4_hierarchical_lowFPR` = **`2.0826 ms/req`** (`438.3 req/s/core`).
- **Task B Next-Distinct-Stage Forecasting (`n = 219` real transitions):** `T4_multitask_causal_GRU` achieves **`87.21%` Top-1** vs. **`81.28%`** empirical prior (exact McNemar `p = 0.0010`, `14` vs. `1`) and **`83.56%`** first-order oracle prior.
- **File-Level vs. Request-Level Labels:** Legacy file-level inheritance still inflates benign FPR to **`65.19%–69.63%`** (vs. **`7.00%–8.80%`** cleaned request-level).
- **Benign FP Root Cause (`n_benign = 443`):** Zero `NORMAL → INJECTION` errors for both `T2` and `T4a`; `20/22` (`90.9%`) `T4a` FPs cluster on `GET /rest/user/whoami` (`10`), `GET /.env/socket.io/` (`6`), and `GET /rest/admin/application-configuration` (`4`). Holdout benign-session FAR is **`0/5` (`0.0%`)** for both `T2` and `T4a`.

---

## Reproducing the Results

```bash
pip install -r v3_pipeline/requirements.txt
cd v3_pipeline
pytest tests/ -v   # 7/7 passing (incl. X-User-Email & JSON/date regression test)

python -m modeling.run_experiment \
  --input ../data_combined/all_sessions.jsonl \
  --splits ../data_combined/splits_v3.json \
  --out-dir ../results_reproduced \
  --epochs 25 --seeds 42 43 44

python -m modeling.benchmark_and_error_analysis
python -m modeling.feature_importance_and_fpr_curve
python -m modeling.eval_noncircular --input ../data_combined/all_sessions.jsonl --splits ../data_combined/splits_v3.json --out-dir ../results_reproduced
python -m modeling.eval_csic2010 --data-dir data_external/csic2010 --out-dir ../results_reproduced
```

---

## Referenced Third-Party Resources (All Publicly Accessible)

- **OWASP Juice Shop:** <https://github.com/juice-shop/juice-shop>
- **OWASP ModSecurity CRS:** <https://coreruleset.org/>
- **MITRE CWE-89 (SQL Injection):** <https://cwe.mitre.org/data/definitions/89.html>
- **MITRE CWE-79 (XSS):** <https://cwe.mitre.org/data/definitions/79.html>
- **MITRE ATT&CK:** <https://attack.mitre.org/>
- **HTTP Dataset CSIC 2010 (archived mirror):** <https://github.com/msudol/Web-Application-Attack-Datasets/tree/master/OriginalDataSets/csic_2010>
- **CIC-IDS2017:** <https://www.unb.ca/cic/datasets/ids-2017.html>

---

## Ethics & Safe Use

All local captures were recorded exclusively against isolated, loopback-bound Docker containers (`127.0.0.1:9000`). No production, public, or third-party systems were targeted, and no personally identifiable information or live session credentials are stored in this repository.
