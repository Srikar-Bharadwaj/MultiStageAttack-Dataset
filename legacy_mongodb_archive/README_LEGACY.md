# Archived Legacy MongoDB Export (Audit Benchmark Only)

> **Warning:** Do **NOT** use the files in this folder as the primary benchmark corpus.

These files (`dataset.npz`, `generated_http_sessions.json`, `generated_training_windows*.json`) are preserved strictly for historical traceability and repetition-bias auditing referenced in the manuscript (Table 3, Table 10, and Fig. 5b):

- **`generated_http_sessions.json`:** 500 sessions, 11,853 rows — **100% HTTP `GET`**, containing only **59 unique `(method, path, query, body)` tuples** (**200.9× reuse ratio**).
- Evaluating `XGB-W` on this archive produces **95.41% accuracy** alongside a collapsed **0.3672 Macro-F1** (see `../data_combined/mongodb_legacy_audit.json`), illustrating how severe template repetition distorts headline accuracy.

Use [`../data_combined/all_sessions.jsonl`](../data_combined/all_sessions.jsonl) for the validated primary corpus (`151` sessions, `4,219` transactions, `908` unique tuples, telemetry-cleaned, dual-labelled).
