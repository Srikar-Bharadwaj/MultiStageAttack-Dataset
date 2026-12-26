# Phase 1 Capture & Annotation Protocol (`v3_pipeline`)

This protocol is designed to directly eliminate **every dataset flaw** flagged in the *Scientific Reports* rejection (Reviewer 1 #2, #3, #4, #7, #8 and Reviewer 2 #2, #3, #4, #8, #9):

1. **Zero block stitching** — every session is a real, continuous end-to-end execution against local Docker containers.
2. **Dual-level request-level ground truth** — background/static requests inside an attack session are labelled `0: NORMAL` rather than inheriting the capture file label, backed by blinded double-annotation and **Cohen's κ**.
3. **Zero resampling** — every session is collected uniquely (`reuse_ratio` target ≈ `1.0×`–`1.5×`, NOT `18×`).
4. **Balanced authentication state** — both `anon` and `user_auth` sessions are captured for **every** stage (target Cramér's V ≤ `0.20` for `has_auth_header` and `has_x_user_email`).
5. **Two distinct web applications** — **OWASP Juice Shop** (Node.js/Express/Angular/SQLite on `127.0.0.1:9000`) and **DVWA** (PHP/Apache/MariaDB on `127.0.0.1:9001`).
6. **Tool-disjoint & app-disjoint metadata** — every session records `app`, `tool_profile`, `payload_library`, `archetype`, `auth_state`, and `operator_id`.

---

## 1. Local Testbed Setup (Already Running)

- **OWASP Juice Shop v20.2.0:** `http://127.0.0.1:9000` (loopback only)
- **DVWA + MariaDB 10.11:** `http://127.0.0.1:9001` (loopback only)
  - First-time initialization: open `http://127.0.0.1:9001/setup.php` in your browser and click **Create / Reset Database**, then log in (`admin` / `password`) and set Security Level to `low` (and optionally capture a subset at `medium`!).

> **Important ethics/safety rule:** Never point any proxy or tool at any external host. `recording_proxy.py` enforces loopback ports `9000`/`9001`/`9002` only.

---

## 2. Folder Naming Convention

Save every captured session export (`.xml`, `.har`, or `.jsonl`) under:

```text
v3_pipeline/raw_captures/<app>/<tool_profile>/<archetype>__<auth_state>__<session_slug>.<ext>
```

Examples:
- `raw_captures/juiceshop/burp_manual/full_sqli__user_auth__js_op1_001.xml`
- `raw_captures/juiceshop/browser_har/benign_hard__anon__js_op2_004.har`
- `raw_captures/dvwa/sqlmap/sqlmap_campaign__user_auth__dvwa_op1_003.jsonl`
- `raw_captures/dvwa/zap/recon_fuzz__anon__dvwa_op2_002.har`

Allowed `<auth_state>` values: `anon`, `user_auth`, `admin_auth`, `mixed_auth_transition`.

Optional sidecar file `<archetype>__<auth_state>__<session_slug>.meta.json`:
```json
{
  "app": "juiceshop",
  "tool_profile": "burp_manual",
  "payload_library": "manual_A",
  "archetype": "full_sqli",
  "auth_state": "user_auth",
  "security_level": "default",
  "pacing_mode": "manual",
  "operator_id": "op1",
  "notes": "Logged in as regular user before probing search and login endpoints"
}
```

---

## 3. Target Session Matrix (Balanced & Realistic)

Aim for **~35–40% purely benign sessions** (including tricky **hard benigns** so the detector cannot cheat on apostrophes, punctuation, numeric IDs, or legitimate 404/401 errors!).

| Archetype | Juice Shop Target | DVWA Target | Auth Split (CRITICAL!) | Notes |
| :--- | :---: | :---: | :--- | :--- |
| `benign_casual` | 70 | 40 | 50% `anon`, 50% `user_auth` | Normal browsing, search, cart/profile reads, asset loads |
| `benign_hard` | 60 | 35 | 40% `anon`, 45% `user_auth`, 15% `admin_auth` | Searches with apostrophes (`O'Brien`), hyphens, numbers, quotes, wrong-password 401s, mistyped 404s, benign admin reads |
| `recon_only` | 40 | 20 | 50% `anon`, 50% `user_auth` | Discovery/probing sessions that stop before fuzzing |
| `recon_fuzz` | 40 | 20 | 50% `anon`, 50% `user_auth` | Probing + boundary/type errors that stop before injection |
| `full_sqli` | 70 | 35 | 50% `anon`, 50% `user_auth` | End-to-end campaign with natural backtracking / interleaved benign clicks |
| `full_xss` | 40 | 20 | 50% `anon`, 50% `user_auth` | Reflected/DOM/stored XSS campaigns |
| `opportunistic` | 30 | 15 | 50% `anon`, 50% `user_auth` | Direct `Normal -> Injection -> Exploitation` (skips Recon/Fuzzing) |
| `sqlmap_campaign` | 30 | 20 | 50% `anon`, 50% `user_auth` | Independent third-party tool (`sqlmap` via `recording_proxy.py`) |
| **Total** | **380** | **205** | **Balanced across stages** | **585 real unique sessions (~35% benign!)** |

Spread these across **at least 3–4 distinct `<tool_profile>` values** (e.g., `burp_manual`, `zap`, `browser_har`, `sqlmap`) so `leave_one_tool_out` cross-validation is meaningful!

> **Header hygiene rule:** Do **not** only log in during benign sessions or only leave out `Authorization` during injection sessions. Mix `anon` and `user_auth` evenly in every archetype. Only send `X-User-Email` where the application naturally sets it or an explicit header test uses it.

---

## 4. Exact 5-Stage Request-Level Rubric (For Both Co-Authors During Blind Audit)

Label **each individual HTTP request** (`0`–`4`) based on **that transaction's own request and response** (using `prev_2_requests_summary` only to resolve genuine ambiguity):

- **`0 — NORMAL`**: Routine browsing, static assets (`.js`, `.css`, `.png`, fonts), standard catalog searches (including legitimate punctuation like apostrophes, hyphens, numbers, normal feedback text), legitimate logins (including mistyped wrong-password `401`), benign admin read by an authorized admin.
- **`1 — RECON`**: Endpoint/directory/technology discovery (hidden paths, `/robots.txt`, `/admin`, `/api/Challenges`, `/phpinfo.php`, backup/config enumeration, parameter existence checks without boundary/injection payloads).
- **`2 — FUZZING`**: Boundary values (`-1`, `0`, `999999`, `null`, `NaN`), wrong data types, oversized inputs, single unclosed metacharacters (`'`, `"`, `<`, `..`), or unexpected HTTP methods/malformed formats **without** structured SQL/XSS syntax.
- **`3 — INJECTION`**: Multi-token structured SQL injection or XSS syntax payloads (boolean logic, `UNION SELECT`, SQL comments, blind timing functions, script/event-handler tags, URL/double-encoded or obfuscated variants) **without** confirmed compromise in the response.
- **`4 — EXPLOITATION`**: Confirmed unauthorized outcome visible in the response (auth bypass returning a session/JWT, SQL query dumping schema/user records/hashes, unauthorized admin config exposure, IDOR returning another user's private data, or unescaped executable XSS payload reflected in HTML).

---

## 5. Step-by-Step Commands (Run Inside `v3_pipeline/`)

```powershell
$PY = "D:\Context-Aware AI Detection of Multi-Stage Injection Attacks\venv\Scripts\python.exe"
Set-Location "D:\Context-Aware AI Detection of Multi-Stage Injection Attacks\v3_pipeline"

# 1. Record a session through the local loopback proxy (point your tool at http://127.0.0.1:8888)
& $PY -m collector.proxy_cli --app dvwa --tool sqlmap --archetype sqlmap_campaign --auth user_auth --operator op1 --port 8888

# 2. Ingest all raw Burp XML / HAR / JSONL captures into unified data_v3/*.jsonl
& $PY -m collector.ingest_captures --raw-root raw_captures --out-dir data_v3

# 3. Audit quality (duplicates, reuse ratio, Cramér's V header balance, signature coverage),
#    generate splits_v3.json, and export a 600-row BLINDED sheet for double-annotation
& $PY -m collector.audit_and_split --input data_v3/all_sessions.jsonl --out-dir data_v3 --export-audit --audit-size 600

# 4. After Annotator 1 and Annotator 2 independently fill human_label_annotator1 / 2
#    (WITHOUT opening human_audit_key_SECRET.csv!), compute Cohen's kappa:
& $PY -m collector.audit_and_split --compute-kappa --annotated-csv data_v3/human_audit_sheet_blind.csv --key-csv data_v3/human_audit_key_SECRET.csv --out-dir data_v3
```

### Reporting Note for the Manuscript
Describe the collection accurately and factually in your paper: report exact counts of real end-to-end sessions captured via each tool (`Burp Suite`, `OWASP ZAP`, `sqlmap`, automated browser/HAR driver), the dual request/session labelling rubric, the Cramér's V header-balance audit, and the blinded double-annotation Cohen's κ (with 95% CI). Do not describe the dataset or manuscript as AI-generated.
