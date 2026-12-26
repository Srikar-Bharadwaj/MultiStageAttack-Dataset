# Blinded Human Audit Findings (Single Annotator, `n = 300`)

> **Transparency note:** One author (`annotator_1_sheet.csv`) independently annotated all 300 stratified blinded transactions without access to automated labels or capture-file metadata. No second human annotator has completed `annotator_2_sheet.csv` yet; all metrics below represent **single-annotator blinded audit vs. automated labelling rubric**—not two-annotator inter-rater reliability. Zero human labels were altered after scoring.

## 1. Pre-Bugfix vs. Post-Bugfix Agreement (Identical 300 Untouched Human Labels)

| Rubric Version | Exact Agreement | Unweighted Cohen's κ (95% CI) | Quadratic-Weighted κ (95% CI) | `INJECTION → NORMAL` | `FUZZING → NORMAL` |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Pre-bugfix** (`v3` original) | `39.33%` | `0.1850` `[0.1122, 0.2596]` | `0.4211` `[0.3154, 0.5177]` | `30` | `26` |
| **Post-bugfix** (`v4` cleaned) | `49.33%` | `0.2498` `[0.1590, 0.3322]` | **`0.7046`** `[0.6144, 0.7703]` | **`0` (`31/32` exact)** | **`4`** |

## 2. Two Concrete Labelling Defects Caught Directly by the Blinded Human Audit

1. **Post-login `X-User-Email` session-echo contamination (`335 / 591 = 56.7%` of pre-fix `INJECTION` labels):**
   - After SQLi login bypass (`admin@juice-sh.op'--`), OWASP Juice Shop echoes that email verbatim inside `X-User-Email` on every subsequent benign request (`GET /rest/admin/application-configuration`, `GET /rest/admin/application-version`, `GET /rest/basket/7`, `GET /api/Users/3`, `GET /api/Challenges/`).
   - Scanning `X-User-Email` inside `collector/schema.py::inspect_payload_signals()` falsely stamped **335 empty benign GET/POSTs** as `INJECTION`. Removing `X-User-Email` from signature scanning (verified by `Referer-only = 0`) cut `INJECTION → NORMAL` disagreements from **`30 → 0`**.
2. **Naive JSON-brace and URL-encoded-digit regex defects in `FUZZING`:**
   - The pre-fix regex in `collector/recording_proxy.py::classify_proxied_request()` matched `{`, `}`, and `"` inside normal JSON e-commerce POST bodies (e.g., `POST /api/BasketItems/ {"ProductId":41,"BasketId":"7","quantity":1}`) and matched `%20` concatenated with year digits (`d=Thu%20Sep%2003%202026` → `202026`) as `5+`-digit boundary fuzzing.
   - Replacing that regex with a double-decoded, JSON-value-aware, date-cache-buster-aware detector (while keeping command/escape probes like `$(whoami)` and `%5C` as `FUZZING`) cut `FUZZING → NORMAL` disagreements from **`26 → 4`**.

*(Regression-locked in `v3_pipeline/tests/test_phase1_pipeline.py::test_rubric_regression_no_x_user_email_or_json_false_labels`.)*

## 3. Why Remaining Unweighted κ Is Moderate (`0.2498`) While Ordinal QWK Is Substantial (`0.7046`)

- **`117 / 152` remaining disagreements (`77.0%`)** are strictly **`NORMAL ↔ RECON` (`0 ↔ 1`)** (`81` rubric `RECON` → human `NORMAL`, mostly routine Angular SPA calls such as `/rest/admin/application-configuration` and `/rest/user/whoami`; `36` rubric `NORMAL` → human `RECON`, mostly routine catalog/search reads inside the single-pass audit).
- On the high-severity attack stages (**`INJECTION`** and **`EXPLOITATION`**), the cleaned rubric achieves **`31/32` (`96.9%`)** exact match on `INJECTION` (`0` misclassified as `NORMAL`) and **`11/12` (`91.7%`)** flagged `≥ INJECTION` on `EXPLOITATION` (`6/12` exact `4`, `5/12` labeled `3` on login-bypass rows with `[JWT_REDACTED]` previews, `1/12` human slip labeled `0`).
- **Actionable takeaway:** Completing a second independent human annotator on `annotator_2_sheet.csv` and explicitly documenting SPA baseline endpoints (`whoami`, `application-configuration`) will tighten `NORMAL ↔ RECON` agreement further.
