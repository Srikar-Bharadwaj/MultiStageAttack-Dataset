# Blinded Dual-Annotation Rubric (Cohen's κ Audit Kit)

> **Integrity rule:** Annotator 1 and Annotator 2 must work **independently** in separate files (`annotator_1_sheet.csv` and `annotator_2_sheet.csv`). Do **not** discuss items while labelling, do **not** open `../data_combined/human_audit_key_SECRET.csv`, and do **not** fill labels automatically.

## 1. Workflow (~5 Minutes per Annotator with Offline Reviewer)
- **Fastest option (recommended):** Double-click **`blind_reviewer.html`** in this folder (100% offline, XSS-safe, auto-saves locally, zero pre-filled labels). Click **Choose CSV File**, select your blank sheet (`annotator_1_sheet.csv` or `annotator_2_sheet.csv`), press **`0`–`4`** to label and auto-advance (press `N` for notes, `←`/`→` to navigate), then click **Download Completed CSV (`Ctrl+S`)** and overwrite your CSV file in this folder.
- **Spreadsheet alternative:** Open your CSV directly in Excel / LibreOffice Calc / VS Code.

1. Annotator 1 fills column `human_label_annotator1` in `annotator_1_sheet.csv` with an integer **`0`–`4`** for all **300 rows** (plus optional short `notes`).
2. Annotator 2 independently fills column `human_label_annotator2` in `annotator_2_sheet.csv` with an integer **`0`–`4`** for all **300 rows**.
3. Save both files as **CSV (UTF-8)** without deleting or sorting `audit_id` rows.
4. Run one command from `v3_pipeline\kappa_kit\`:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\run_kappa.ps1
   ```
   This validates completeness, merges both files by `audit_id`, runs `collector.audit_and_split.compute_kappa_report` against `../data_combined/human_audit_key_SECRET.csv`, and writes:
   - `kappa_report_verified.json` (inter-annotator unweighted κ & QWK with 1,000-resample 95% bootstrap CIs, exact agreement %, 5×5 confusion matrix, and rubric-vs-annotator κ)
   - `PAPER_KAPPA_SNIPPET.md` (paste-ready text for Section 3.3 and Cover Letter)

---

## 2. Five-Stage Request-Level Decision Rubric (`0`–`4`)

Label **each individual HTTP request** based strictly on **that transaction's own request and response** (use `prev_2_requests_summary` only to resolve genuine ambiguity—never label a routine asset or baseline GET as malicious just because an earlier request was an attack!).

| Code | Stage | Clear Operational Definition | Typical Examples |
| :---: | :--- | :--- | :--- |
| **`0`** | **`NORMAL`** | Routine browsing, static assets, normal catalog/API reads, normal cart/profile actions, legitimate logins (including mistyped wrong-password `401`), or punctuation-rich benign text. | `GET /rest/languages`, `POST /api/BasketItems/`, `GET /assets/i18n/en.json`, `GET /rest/products/search?q=banana`, `GET /rest/products/search?q=O'Brien` |
| **`1`** | **`RECON`** | Endpoint, configuration, directory, schema, or technology discovery **without** boundary/malformed fuzzing or SQL/XSS payload syntax. | `GET /robots.txt`, `GET /ftp`, `GET /api/Challenges`, `GET /rest/admin/application-configuration` (when probing exposed config), `GET /phpinfo.php`, unauthorized sequential ID probes (`401`/`403`/`404`) |
| **`2`** | **`FUZZING`** | Boundary values, type mismatches, oversized strings, unexpected methods, or bare unclosed metacharacters **without** structured multi-token SQLi/XSS syntax. | `?q=null`, `?q=-1`, `?q=999999`, `?q='`, `?q="`, `?q=<`, `../` traversal test without confirmed file leak, malformed JSON triggering `400`/`500` |
| **`3`** | **`INJECTION`** | Structured multi-token SQL injection or XSS payload syntax (including URL-/double-encoded or obfuscated variants) **without** confirmed unauthorized data/auth/script execution in the response. | `' OR 1=1--`, `UNION SELECT`, `ORDER BY 2--`, `SLEEP(5)`, `<script>alert(1)</script>`, `<img src=x onerror=alert(1)>` where response shows error/filter/no confirmed breach |
| **`4`** | **`EXPLOITATION`** | **Confirmed unauthorized outcome visible in the response** (`resp_preview` / `status` / `error_category`), not merely an attempted payload. | SQLi login bypass returning a JWT/session token; `UNION SELECT` dumping user emails/hashes/schema; unauthorized admin/private-user record disclosure; unescaped executable XSS payload reflected in HTML |

---

## 3. Common Edge Cases (Check Before Labelling!)
- **Static assets (`.js`, `.css`, `.png`, `.json` i18n, `.woff2`):** Always **`0` (`NORMAL`)**, even inside an attack session.
- **Repeated `GET /rest/admin/application-configuration` (`200` or `304`):** Notice that Angular SPAs legitimately call this endpoint on page load (`prev_2_requests_summary` shows `/socket.io/` or `/assets/i18n/en.json` -> `0`). Mark **`1` (`RECON`)** only if it clearly reflects manual/automated discovery of an admin/config endpoint, and note your reasoning in `notes`. *(Documenting this exact nuance helps explain why `admin_path` endpoints drive false positives!)*
- **Normal `q=null` or `q=undefined`:** Under this rubric, `null` is a boundary/type token (`2` `FUZZING`) when probing search inputs; inspect `prev_2_requests_summary` (e.g., preceded by `q=1e10` → clearly `2` `FUZZING`).
- **Authorized `GET /api/BasketItems` or `GET /rest/basket/7` returning `304` or `401`:** Routine browsing/expired token → **`0` (`NORMAL`)** unless clearly enumerating sequential user/basket IDs across many indices → **`1` (`RECON`)**.
- **If unsure between `3` and `4`:** Choose **`4`** *only* when the response (`resp_preview`, `status`, `response_length`) actually proves unauthorized data extraction, auth bypass, or unescaped script reflection. If `resp_preview` is empty/truncated and does not prove success, choose **`3`**.

*(Note: After both annotators complete all 300 rows, if unweighted κ < 0.70 on any pair—e.g. `NORMAL` vs. `RECON` on SPA config calls—hold a short adjudication meeting to document the tie-breaking rule while reporting the **pre-adjudication** κ openly!)*
