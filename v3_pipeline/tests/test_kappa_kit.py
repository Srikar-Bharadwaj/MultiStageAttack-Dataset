"""Unit tests for kappa_kit merge & scoring helper using temporary fixtures only."""
from __future__ import annotations

import csv
import json
import subprocess
import sys
from pathlib import Path

KIT = Path(__file__).resolve().parent.parent / "kappa_kit" / "merge_and_score_kappa.py"


def test_merge_and_score_kappa_fixture(tmp_path: Path) -> None:
    cols = [
        "audit_id", "app", "method", "path", "query", "body", "status",
        "response_length", "content_type", "error_category", "resp_preview",
        "prev_2_requests_summary",
    ]
    base_csv = tmp_path / "base.csv"
    a1_csv = tmp_path / "a1.csv"
    a2_csv = tmp_path / "a2.csv"
    key_csv = tmp_path / "key.csv"
    out_dir = tmp_path / "out"

    labels_auto = [0, 0, 1, 1, 2, 2, 3, 3, 4, 4]
    labels_a1 = [0, 0, 1, 1, 2, 2, 3, 3, 4, 3]
    labels_a2 = [0, 1, 1, 1, 2, 2, 3, 3, 4, 4]

    with base_csv.open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols + ["human_label_annotator1", "human_label_annotator2", "notes"])
        w.writeheader()
        for i in range(10):
            row = {c: "" for c in cols}
            row["audit_id"] = f"AUD_{i+1:04d}"
            row["method"] = "GET"
            row["path"] = f"/test/{i}"
            w.writerow(row)

    for p, col, vals in [(a1_csv, "human_label_annotator1", labels_a1), (a2_csv, "human_label_annotator2", labels_a2)]:
        with p.open("w", encoding="utf-8", newline="") as f:
            w = csv.DictWriter(f, fieldnames=cols + [col, "notes"])
            w.writeheader()
            for i, v in enumerate(vals):
                row = {c: "" for c in cols}
                row["audit_id"] = f"AUD_{i+1:04d}"
                row[col] = str(v)
                w.writerow(row)

    with key_csv.open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["audit_id", "auto_request_stage"])
        w.writeheader()
        for i, v in enumerate(labels_auto):
            w.writerow({"audit_id": f"AUD_{i+1:04d}", "auto_request_stage": str(v)})

    res = subprocess.run(
        [sys.executable, str(KIT), "--a1", str(a1_csv), "--a2", str(a2_csv),
         "--base", str(base_csv), "--key", str(key_csv), "--out-dir", str(out_dir)],
        capture_output=True, text=True, check=False,
    )
    assert res.returncode == 0, res.stdout + res.stderr
    rep = json.loads((out_dir / "kappa_report_verified.json").read_text(encoding="utf-8"))
    assert rep["annotator1_vs_annotator2"]["n"] == 10
    assert rep["num_disagreements_a1_a2"] == 2
    assert (out_dir / "PAPER_KAPPA_SNIPPET.md").exists()
