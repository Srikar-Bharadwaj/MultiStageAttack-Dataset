"""Validate, merge, and score independent dual-annotator CSVs (Option A).

Never fabricates labels. Fails loudly if any annotator row is missing or invalid.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from collector.audit_and_split import STAGES, compute_kappa_report

VALID = {"0", "1", "2", "3", "4"}


def _load_single(path: Path, col: str) -> dict[str, tuple[str, str]]:
    out: dict[str, tuple[str, str]] = {}
    with path.open("r", encoding="utf-8-sig", newline="") as fh:
        reader = csv.DictReader(fh)
        if col not in (reader.fieldnames or []):
            raise ValueError(f"{path} is missing required column '{col}'")
        for row in reader:
            aid = (row.get("audit_id") or "").strip()
            lbl = (row.get(col) or "").strip()
            note = (row.get("notes") or "").strip()
            if aid:
                out[aid] = (lbl, note)
    return out


def _interpret_kappa(k: float) -> str:
    if k >= 0.81:
        return "almost perfect"
    if k >= 0.61:
        return "substantial"
    if k >= 0.41:
        return "moderate"
    if k >= 0.21:
        return "fair"
    return "slight"


def main() -> None:
    ap = argparse.ArgumentParser(description="Merge two independent annotator CSVs and compute Cohen's kappa.")
    ap.add_argument("--a1", default="annotator_1_sheet.csv")
    ap.add_argument("--a2", default="annotator_2_sheet.csv")
    ap.add_argument("--base", default="../data_combined/human_audit_sheet_blind.csv")
    ap.add_argument("--key", default="../data_combined/human_audit_key_SECRET.csv")
    ap.add_argument("--out-dir", default=".")
    args = ap.parse_args()

    base_p = Path(args.base)
    a1_p = Path(args.a1)
    a2_p = Path(args.a2)
    key_p = Path(args.key)
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    a1 = _load_single(a1_p, "human_label_annotator1")
    a2 = _load_single(a2_p, "human_label_annotator2")

    with base_p.open("r", encoding="utf-8-sig", newline="") as fh:
        reader = csv.DictReader(fh)
        fields = list(reader.fieldnames or [])
        base_rows = list(reader)

    bad_a1 = [r["audit_id"] for r in base_rows if a1.get(r["audit_id"], ("", ""))[0] not in VALID]
    bad_a2 = [r["audit_id"] for r in base_rows if a2.get(r["audit_id"], ("", ""))[0] not in VALID]
    if bad_a1 or bad_a2:
        print(f"INCOMPLETE ANNOTATIONS:")
        print(f"  Annotator 1 missing/invalid rows: {len(bad_a1)} (first 5: {bad_a1[:5]})")
        print(f"  Annotator 2 missing/invalid rows: {len(bad_a2)} (first 5: {bad_a2[:5]})")
        print("  Fill integers 0-4 in both separate CSVs and re-run. No fabricated labels allowed.")
        sys.exit(2)

    merged_csv = out_dir / "human_audit_sheet_completed.csv"
    disagreements = []
    with merged_csv.open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        for row in base_rows:
            aid = row["audit_id"]
            l1, n1 = a1[aid]
            l2, n2 = a2[aid]
            row["human_label_annotator1"] = l1
            row["human_label_annotator2"] = l2
            row["notes"] = " | ".join(x for x in (f"A1:{n1}" if n1 else "", f"A2:{n2}" if n2 else "") if x)
            w.writerow(row)
            if l1 != l2:
                disagreements.append((aid, row["method"], row["path"], l1, l2))

    rep = compute_kappa_report(str(merged_csv), str(key_p))
    rep["num_disagreements_a1_a2"] = len(disagreements)
    out_json = out_dir / "kappa_report_verified.json"
    out_json.write_text(json.dumps(rep, indent=2), encoding="utf-8")

    # Save disagreement list for transparent post-κ adjudication
    dis_csv = out_dir / "disagreements_to_adjudicate.csv"
    with dis_csv.open("w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["audit_id", "method", "path", "annotator1", "annotator2"])
        w.writerows(disagreements)

    m12 = rep["annotator1_vs_annotator2"]
    m_a1 = rep["auto_rubric_vs_annotator1"]
    m_a2 = rep["auto_rubric_vs_annotator2"]
    snippet = (
        f"# Verified Blinded Double-Annotation Reliability (n = {m12['n']})\n\n"
        f"- **Inter-annotator (A1 vs A2):** Exact agreement = **{m12['exact_agreement_pct']:.2f}%**, "
        f"unweighted Cohen's κ = **{m12['cohen_kappa']:.4f}** (95% CI `[{m12['cohen_kappa_ci95'][0]:.4f}, {m12['cohen_kappa_ci95'][1]:.4f}]`, "
        f"{_interpret_kappa(m12['cohen_kappa'])} agreement), quadratic-weighted κ = **{m12['quadratic_weighted_kappa']:.4f}** "
        f"(95% CI `[{m12['qwk_ci95'][0]:.4f}, {m12['qwk_ci95'][1]:.4f}]`).\n"
        f"- **Auto-rubric vs Annotator 1:** Agree = **{m_a1['exact_agreement_pct']:.2f}%**, "
        f"κ = **{m_a1['cohen_kappa']:.4f}** (95% CI `[{m_a1['cohen_kappa_ci95'][0]:.4f}, {m_a1['cohen_kappa_ci95'][1]:.4f}]`), "
        f"QWK = **{m_a1['quadratic_weighted_kappa']:.4f}**.\n"
        f"- **Auto-rubric vs Annotator 2:** Agree = **{m_a2['exact_agreement_pct']:.2f}%**, "
        f"κ = **{m_a2['cohen_kappa']:.4f}** (95% CI `[{m_a2['cohen_kappa_ci95'][0]:.4f}, {m_a2['cohen_kappa_ci95'][1]:.4f}]`), "
        f"QWK = **{m_a2['quadratic_weighted_kappa']:.4f}**.\n"
        f"- **Disagreements to review:** `{len(disagreements)}` rows saved in `disagreements_to_adjudicate.csv`.\n\n"
        f"## Manuscript Paste-Ready Sentence (Section 3.3)\n\n"
        f"> To validate the request-level ground truth, two authors independently annotated a stratified blinded "
        f"sample of n = {m12['n']} transactions using the five-stage rubric without access to capture-file labels "
        f"or automated tags, achieving {m12['exact_agreement_pct']:.2f}% exact agreement, unweighted Cohen's "
        f"κ = {m12['cohen_kappa']:.4f} (95% CI [{m12['cohen_kappa_ci95'][0]:.4f}, {m12['cohen_kappa_ci95'][1]:.4f}]; "
        f"{_interpret_kappa(m12['cohen_kappa'])}), and quadratic-weighted κ = {m12['quadratic_weighted_kappa']:.4f} "
        f"(95% CI [{m12['qwk_ci95'][0]:.4f}, {m12['qwk_ci95'][1]:.4f}]). Agreement between the evidence-backed "
        f"labelling rubric and the two annotators was κ = {m_a1['cohen_kappa']:.4f} (Annotator 1) and "
        f"κ = {m_a2['cohen_kappa']:.4f} (Annotator 2).\n"
    )
    (out_dir / "PAPER_KAPPA_SNIPPET.md").write_text(snippet, encoding="utf-8")
    print(f"OK! Saved -> {out_json}, {dis_csv}, and PAPER_KAPPA_SNIPPET.md")
    print(f"  A1 vs A2: agree={m12['exact_agreement_pct']}%, kappa={m12['cohen_kappa']} {m12['cohen_kappa_ci95']}, QWK={m12['quadratic_weighted_kappa']}")


if __name__ == "__main__":
    main()
