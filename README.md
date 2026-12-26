# Multi-Stage Web Injection Attack Dataset & Causal Detection Pipeline

This **public repository** contains the primary dataset, audit reports, deterministic splits, verified experimental outputs, 300-DPI figures, and reproducible Python pipeline accompanying the manuscript:

> **"Context-Aware Detection of Multi-Stage Web Injection Attacks Using Strictly Causal Sequential HTTP Analysis"**  
> Koustav Mitra, Ganesh Khekare\*, Murikipudi Bharadwaj, and Rokalla Sanjay  
> School of Computer Science and Engineering, Vellore Institute of Technology (VIT), Vellore, Tamil Nadu, India

---

## Key Methodological Upgrades (Addressing Peer-Review Validity Requirements)

1. **No Markov block stitching:** The primary corpus unifies three un-stitched, real local OWASP Juice Shop (`v20.2.0`, `127.0.0.1:9000`) capture sources rather than composing single-stage blocks.
2. **Telemetry & credential hygiene:** **71 leaked external browser telemetry requests** (from `twitter.com`, `x.com`, `accounts.google.com`, `accounts.youtube.com`, `play.google.com`, and `www.gstatic.com`) were detected and stripped from the original Burp Suite exports. All `Authorization`, `Cookie`, `Set-Cookie`, `X-Auth-Token`, JWTs, and password fields are redacted (`[REDACTED]`).
3. **Dual request-level ground truth:** Every HTTP transaction carries `request_stage ∈ {0..4}` (separating **1,736 background `NORMAL` requests** inside attack sessions from actual attack transactions) alongside `label_basis` and `confirmed_exploit` evidence.
4. **Artifact-free causal features:** All primary models exclude `has_auth_header`, `has_cookie`, `has_x_user_email`, and `log_request_index` by default (Cramér's V audited in `audit_report_v3.json`; full-pipeline shortcut ablations confirm ≤ +0.80 pp shift).
5. **Anti-circularity & external validation:** Dropping 10 rubric-overlapping features leaves `XGB-W` at **89.85% accuracy / 0.9032 Macro-F1**. The request-only Tier-1 layer is additionally benchmarked on the full deduplicated **CSIC 2010** dataset (**34,415 unique requests; `n_test = 10,325`**).
6. **Transparent separation of legacy data:** An older MongoDB export (**500 sessions; 11,853 GET-only rows; 59 unique tuples = 200.9× reuse**) is quarantined in [`legacy_mongodb_archive/`](legacy_mongodb_archive/) strictly as a repetition-bias audit benchmark and is **never** mixed into the primary corpus.

---

## Repository Structure

| Path | Description |
| :--- | :--- |
| [`data_combined/all_sessions.jsonl`](data_combined/all_sessions.jsonl) | **Primary corpus:** 151 sessions, 4,219 HTTP transactions, 908 unique tuples (`4.65×` reuse), real timestamps (0 missing), credentials redacted. |
| `data_combined/audit_report_v3.json` | Complete per-stage counts, unique counts, Cramér's V header-shortcut audit, real inter-arrival statistics, and warnings. |
| `data_combined/build_report.json` | Source breakdown (`burp_sqlrequests`: 62, `burp_stage_extra`: 29, `live_augmentor`: 60) and dropped external telemetry count (`71`). |
| `data_combined/splits_v3.json` | Deterministic splits (`holdout_70_15_15`, `stratified_session_5fold`, `leave_one_tool_out`) and cross-split overlap audit. |
| `data_combined/human_audit_sheet_blind.csv` | Stratified **300-row blinded** annotation sheet (automated labels withheld) prepared for independent two-annotator Cohen's κ verification. *(The answer-key CSV is intentionally excluded from version control.)* |
| `data_combined/mongodb_legacy_audit.json` | Audit summary of the archived 59-template MongoDB export (`200.9×` reuse). |
| [`results_combined/`](results_combined/) | Verified JSON reports (`experiment_report_v3.json`, `noncircular_and_source_comparison.json`, `csic2010_results.json`), `holdout_clean_summary.csv`, `PAPER_TABLES_READY.md`, and all 8 300-DPI figures (`figures/fig0_*.png`–`fig7_*.png`). |
| [`v3_pipeline/`](v3_pipeline/) | Complete reproducible code: `collector/`, `modeling/`, `tests/`, `CAPTURE_PROTOCOL.md`, `requirements.txt`, and PowerShell orchestration scripts. |
| [`legacy_mongodb_archive/`](legacy_mongodb_archive/) | Quarantined earlier MongoDB export (see [`README_LEGACY.md`](legacy_mongodb_archive/README_LEGACY.md) for the repetition-bias warning). |

---

## Primary Corpus Breakdown (`n = 4,219`, 151 Sessions)

| Stage | Name | Requests (%) | Unique Tuples | Reuse | Auth Header % | SQLi/XSS Sig. % | Confirmed Exploit % |
| :---: | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| 0 | `NORMAL` | 2,449 (58.0%) | 642 | 3.81× | 27.7% | 0.0% | 0.0% |
| 1 | `RECON` | 839 (19.9%) | 58 | 14.47× | 25.3% | 0.0% | 0.0% |
| 2 | `FUZZING` | 328 (7.8%) | 141 | 2.33× | 18.9% | 0.0% | 0.0% |
| 3 | `INJECTION` | 591 (14.0%) | 98 | 6.03× | 2.4% | 100.0% | 0.0% |
| 4 | `EXPLOITATION` | 12 (0.3%) | 4 | 3.00× | 0.0% | 100.0% | 100.0% |

> **Known Limitations (Disclosed Openly):**
> - **Stage 4 (`EXPLOITATION`) scarcity:** Only 12 verified rows (4 unique; 2 in held-out test) exist in this corpus; Stage 4 test metrics are preliminary.
> - **Blinded human audit pending:** Automated rubric labels are audited via the 36-feature anti-circularity test (`89.85%` acc). Independent two-annotator labels on `human_audit_sheet_blind.csv` have not yet been populated; no unverified κ values are claimed.
> - **Single-app sequential sessions:** End-to-end sequential evaluation (`T2`–`T4`) uses OWASP Juice Shop (`Node.js/Express/SQLite`). Cross-application request-level validation uses **CSIC 2010** (`n_test = 10,325`).

---

## Headline Verified Results

| Setting / Model | Accuracy | Macro-F1 | Benign FPR | ROC-AUC | Recall @ 5% FPR |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Holdout (`n = 749`): `T1_stateless_XGB` | 86.52% | 0.8751 | 14.32% | 0.9359 | 45.83% |
| Holdout (`n = 749`): `T2_windowed_XGB` | 91.59% | 0.9159 | 10.63% | 0.9715 | 78.12% |
| Holdout (`n = 749`): `T3_ensemble_XGB_LSTM` | 91.32% | 0.9141 | 11.28% | **0.9782** | **86.11%** |
| Holdout (`n = 749`): `T4_hierarchical_lowFPR` | **92.39%** | **0.9223** | **8.24%** | 0.9718 | 75.35% |
| 5-Fold CV: `T3_ensemble_XGB_LSTM` | **88.96 ± 1.76%** | **0.8933 ± 0.0270** | 10.45 ± 1.95% | — | — |
| 5-Fold CV: `T4_hierarchical_lowFPR` | 84.83 ± 2.61% | 0.8318 ± 0.0389 | **5.66 ± 1.67%** | — | — |
| Anti-Circularity (`−10` rubric features): `XGB-W` | 89.85% | 0.9032 | 12.15% | 0.9572 | 73.96% |
| External **CSIC 2010** (`n_test = 10,325`): `TF-IDF LR` | **96.13%** | **0.9609** | **0.64%** | **0.9936** | **97.22%** |

- **Task B Next-Distinct-Stage Forecasting (`n = 234` real transitions):** `T4_multitask_causal_GRU` achieves **82.91% Top-1** vs. **68.38%** predicted-stage empirical prior (exact McNemar **p < 0.0001**, 39 vs. 5 discordant transitions) and **72.65%** first-order oracle prior.
- **Noisy File-Level vs. Request-Level Labels:** Using legacy capture-file inheritance inflates benign FPR to **68.15%–70.37%** (vs. **10.63%–14.53%** with dual request-level labels).

---

## Reproducing the Results

```bash
# 1. Install dependencies (Python 3.10–3.13)
pip install -r v3_pipeline/requirements.txt

# 2. Run automated causal & ingestion invariant tests
cd v3_pipeline
pytest tests/ -v

# 3. Re-run the full 4-tier experiment on the primary corpus
python -m modeling.run_experiment \
  --input ../data_combined/all_sessions.jsonl \
  --splits ../data_combined/splits_v3.json \
  --out-dir ../results_reproduced \
  --epochs 25 --seeds 42 43 44

# 4. Re-run anti-circularity & label-comparison audit
python -m modeling.eval_noncircular \
  --input ../data_combined/all_sessions.jsonl \
  --splits ../data_combined/splits_v3.json \
  --mongodb-jsonl ../legacy_mongodb_archive/generated_http_sessions.json \
  --out-dir ../results_reproduced

# 5. External CSIC 2010 benchmark (place raw .txt files from the archive below into data_external/csic2010/)
python -m modeling.eval_csic2010 \
  --data-dir data_external/csic2010 \
  --out-dir ../results_reproduced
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
