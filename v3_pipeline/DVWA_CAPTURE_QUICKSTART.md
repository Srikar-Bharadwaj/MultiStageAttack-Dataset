# DVWA Multi-Application Capture Quickstart (Option B — Q1 Upgrade Path)

> **Purpose:** Closes the #1 remaining limitation cited by tough Q1 reviewers—extending multi-stage *sequential* evaluation beyond OWASP Juice Shop to a second independent web stack (**DVWA** — PHP/Apache/MariaDB), while expanding **confirmed `EXPLOITATION`** (`n = 12` → target `≥ 120`) and **hard-benign** sessions (`26` → target `≥ 80`).
> **Safety boundary:** Loopback-only local Docker lab (`127.0.0.1:9001`). Never target external hosts.

## 1. Local Containers (Already Running & Verified HTTP 200)
- `msad-juiceshop`: `http://127.0.0.1:9000`
- `msad-dvwa` + `msad-dvwa-db`: `http://127.0.0.1:9001` (MariaDB on internal `msad-net`)
- One-time DVWA check: open `http://127.0.0.1:9001/setup.php` in your browser if prompted, click **Create / Reset Database**, sign in (`admin` / `password`), and set **DVWA Security → `low`** (optionally add a subset at `medium` for realism).

## 2. Recommended Minimum Capture Batch (High ROI for *JISA* / *Cybersecurity* / *IJIS*)

Save exported Burp XML (`.xml`), browser HAR (`.har`), or proxy JSONL (`.jsonl`) files directly under `v3_pipeline\raw_captures\dvwa\<tool_profile>\`:

| Archetype | DVWA Target | Juice Shop Top-Up | Auth Split | Why It Matters |
| :--- | :---: | :---: | :--- | :--- |
| `benign_casual` | 20 sessions | +10 | 50% `anon`, 50% `user_auth` | Lowers session-level FAR binomial CI width |
| `benign_hard` | 20 sessions | +15 | 50% `anon`, 50% `user_auth` | Apostrophes (`O'Brien`), quotes, hyphens, JSON snippets, wrong-password `401`s, mistyped `404`s |
| `recon_only` | 15 sessions | — | 50% `anon`, 50% `user_auth` | Separates benign SPA navigation from genuine discovery |
| `recon_fuzz` | 15 sessions | — | 50% `anon`, 50% `user_auth` | Boundary inputs (`-1`, `null`, lone `'`, `<`) |
| `full_sqli` | 25 sessions | +15 (confirmed) | 50% `anon`, 50% `user_auth` | Cross-app SQLi sequences + confirmed data/auth responses (`EXPLOITATION`) |
| `full_xss` | 15 sessions | +10 (confirmed) | 50% `anon`, 50% `user_auth` | Reflected & stored XSS sequences + confirmed HTML reflection |
| **Total New** | **110 DVWA** | **+50 Juice Shop** | **Balanced** | Enables genuine **Juice Shop ↔ DVWA cross-app sequential transfer** |

**Filename convention:** `<archetype>__<auth_state>__<slug>.xml` (or `.har` / `.jsonl`), e.g.:
- `raw_captures\dvwa\burp_manual\benign_hard__user_auth__dvwa_001.xml`
- `raw_captures\dvwa\browser_har\benign_casual__anon__dvwa_001.har`
- `raw_captures\dvwa\burp_manual\full_sqli__user_auth__dvwa_001.xml`

## 3. Recording Through the Loopback Proxy (Optional Alternative to Burp Export)
```powershell
$PY = "D:\Context-Aware AI Detection of Multi-Stage Injection Attacks\venv\Scripts\python.exe"
Set-Location "D:\Context-Aware AI Detection of Multi-Stage Injection Attacks\v3_pipeline"

# Start loopback-only recording proxy on port 8888 (auto-redacts credentials & flushes atomically)
& $PY -m collector.proxy_cli --app dvwa --tool burp_manual --archetype benign_hard --auth user_auth --operator op1 --port 8888
```
Point your browser/Burp upstream proxy at `http://127.0.0.1:8888`, browse/test `http://127.0.0.1:9001`, then press `Ctrl+C` to finalize the `.jsonl` capture.

## 4. Ingest, Audit, Cross-App Train & Regenerate Tables/Figures
```powershell
Set-Location "D:\Context-Aware AI Detection of Multi-Stage Injection Attacks\v3_pipeline"

# 1. Ingest all captures under raw_captures\ into data_v3\ (exports 600-row blinded audit CSV too)
powershell -ExecutionPolicy Bypass -File .\run_pipeline.ps1 -Mode ingest-and-audit -RawRoot raw_captures -OutDir data_v3 -AuditSize 600

# 2. Train 4-tier ladder + 5-fold CV + leave-one-tool-out + Juice Shop <-> DVWA cross-app transfer
powershell -ExecutionPolicy Bypass -File .\run_pipeline.ps1 -Mode train -OutDir data_v3 -ResultsDir results_v3 -Epochs 35 -Seeds 42,43,44

# 3. Export publication-ready tables & figures from results_v3\
& "D:\Context-Aware AI Detection of Multi-Stage Injection Attacks\venv\Scripts\python.exe" -m modeling.export_paper_tables --data-dir data_v3 --results-dir results_v3
& "D:\Context-Aware AI Detection of Multi-Stage Injection Attacks\venv\Scripts\python.exe" -m modeling.generate_paper_figures --data-dir data_v3 --results-dir results_v3
```

> **Tip:** Once `cross_app` results (`Juice Shop → DVWA` and `DVWA → Juice Shop`) and expanded `EXPLOITATION` counts exist, update `Version 2 - Copy.docx` and the public repo `data_v3/` + `results_v3/`—that single step moves the paper solidly into competitive Q1 security venue territory (*JISA*, *Cybersecurity*, *IJIS*).
