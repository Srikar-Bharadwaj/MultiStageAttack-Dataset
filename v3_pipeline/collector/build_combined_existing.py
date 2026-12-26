"""
Automated builder that unifies ALL legitimate existing local datasets without
requiring new manual capture sessions:

1. MultiStageAttackDetector/SQLrequests/ (62 real Burp XMLs, Juice Shop)
   -> strictly filters OUT leaked external browser telemetry hosts
      (twitter.com, x.com, accounts.google.com, youtube.com, gstatic.com, etc.)!
2. Project-Dataset/Stage_2_Fuzzing, Stage_3_Injection, Stage_4_Exploitation/
   (30 additional real Burp XMLs from localhost, adding 153 brand-new unique requests!)
3. MultiStageAttackDetector/augmented_corpus.json
   (60 live Juice Shop sessions, 1,238 requests, 180 unique templates)
4. MultiStageAttack-SyntheticDataset/generated_http_sessions.json (MongoDB export)
   -> saved SEPARATELY as data_combined/mongodb_legacy_sessions.jsonl with a full
      audit JSON so it can be transparently evaluated as a legacy comparison
      without inflating/polluting the primary real-capture corpus!

NOTE: Zero Markov block stitching, zero synthetic timestamps, zero fabricated
human annotations. Real capture timestamps are preserved where recorded.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from .audit_and_split import (
    export_blinded_audit,
    request_tuple_key,
    run_audit,
    _split_overlap,
)
from .ingest_captures import (
    _decode_burp_node,
    _make_record,
    _parse_burp_time,
    _split_http_message,
)
from .schema import ALLOWED_HOSTS, STAGES, STAGE_TO_INDEX, SessionRecord

FOLDER_TO_STAGE = {
    "normal": ("NORMAL", 0),
    "recon": ("RECON", 1),
    "fuzzing": ("FUZZING", 2),
    "injection": ("INJECTION", 3),
    "exploitation": ("EXPLOITATION", 4),
    "stage_2_fuzzing": ("FUZZING", 2),
    "stage_3_injection": ("INJECTION", 3),
    "stage_4_exploitation": ("EXPLOITATION", 4),
}


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _parse_burp_xml_scoped(
    filepath: str,
    source_tag: str,
    folder_stage_name: str,
    folder_stage_idx: int,
    session_id: str,
    seen_file_hashes: Dict[str, str],
) -> Tuple[Optional[SessionRecord], int, int]:
    """Parse one Burp XML strictly filtering to loopback hosts only. Returns (session, dropped_ext_count, dup_skipped)."""
    digest = _sha256_file(filepath)
    if digest in seen_file_hashes:
        return None, 0, 1
    seen_file_hashes[digest] = filepath

    with open(filepath, "rb") as fh:
        head = fh.read(4096)
    if b"<!ENTITY" in head:
        return None, 0, 0

    root_el = ET.parse(filepath).getroot()
    records = []
    last_ts: Optional[float] = None
    dropped_external = 0

    archetype = "benign_casual" if folder_stage_idx == 0 else f"capture_{folder_stage_name.lower()}"

    for item in root_el.findall("item"):
        url_text = item.findtext("url") or ""
        raw_req = _decode_burp_node(item.find("request"))
        start_line, req_headers, req_body = _split_http_message(raw_req)
        parts = start_line.split()
        if not parts:
            continue
        method = parts[0].upper()
        target = parts[1] if len(parts) > 1 else (item.findtext("path") or "/")
        sp = urlsplit(target)
        host_hdr = next((v for k, v in req_headers.items() if k.lower() == "host"), "")
        host_cand = (urlsplit(url_text).hostname or host_hdr.split(":")[0]).strip().lower()
        if host_cand and host_cand not in ALLOWED_HOSTS:
            dropped_external += 1
            continue

        raw_resp = _decode_burp_node(item.find("response"))
        _, resp_headers, resp_body = _split_http_message(raw_resp)
        try:
            status = int((item.findtext("status") or "0").strip())
        except ValueError:
            status = 0
        try:
            rlen = int((item.findtext("responselength") or "0").strip())
        except ValueError:
            rlen = len(resp_body.encode("utf-8", errors="ignore"))
        if rlen == 0 and resp_body:
            rlen = len(resp_body.encode("utf-8", errors="ignore"))
        ts = _parse_burp_time(item.findtext("time") or "")

        rec, last_ts = _make_record(
            seq_idx=len(records),
            ts=ts,
            last_ts=last_ts,
            method=method,
            path=sp.path or "/",
            query=sp.query,
            raw_body=req_body,
            raw_headers=req_headers,
            status=status,
            resp_bytes_len=rlen,
            resp_text=resp_body,
            resp_headers=resp_headers,
            latency_ms=0.0,
            tool_profile=source_tag,
            archetype=archetype,
            session_id=session_id,
            overrides={},
        )
        # Preserve original folder/capture label separately for side-by-side comparison!
        rec_dict = rec
        records.append((rec_dict, folder_stage_idx))

    if not records:
        return None, dropped_external, 0

    auth_hits = sum(1 for r, _ in records if r.has_auth_header)
    if auth_hits == 0:
        auth_state = "anon"
    elif auth_hits == len(records):
        auth_state = "user_auth"
    else:
        auth_state = "mixed_auth_transition"

    sr = SessionRecord(
        session_id=session_id,
        app="juiceshop",
        tool_profile=source_tag,
        payload_library=source_tag,
        archetype=archetype,
        auth_state=auth_state,
        security_level="default",
        pacing_mode="captured_xml",
        requests=[r for r, _ in records],
    )
    sr_dict = sr.to_dict()
    for r_obj, f_idx in zip(sr_dict["requests"], [f for _, f in records]):
        r_obj["capture_file_stage"] = f_idx
        r_obj["capture_file_stage_name"] = STAGES[f_idx]
    return sr_dict, dropped_external, 0  # type: ignore[return-value]


def _load_augmented_corpus(path: str) -> List[Dict[str, Any]]:
    if not os.path.exists(path):
        return []
    entries = json.load(open(path, "r", encoding="utf-8"))
    out: List[Dict[str, Any]] = []
    for entry in entries:
        sid = str(entry["name"])
        st_name = str(entry["stage"]).upper()
        st_idx = STAGE_TO_INDEX.get(st_name, 0)
        arch = "benign_casual" if st_idx == 0 else f"live_aug_{st_name.lower()}"
        reqs_out = []
        last_ts: Optional[float] = None
        for idx, r in enumerate(entry.get("requests") or []):
            ts = float(r["epoch"]) if r.get("epoch") is not None else None
            rec, last_ts = _make_record(
                seq_idx=idx,
                ts=ts,
                last_ts=last_ts,
                method=str(r.get("method", "GET")).upper(),
                path=str(r.get("path", "/")) or "/",
                query=str(r.get("query", "")),
                raw_body=str(r.get("body", "")),
                raw_headers=r.get("headers") or {},
                status=int(r.get("status", 0)),
                resp_bytes_len=int(r.get("response_length", 0)),
                resp_text="",
                resp_headers={},
                latency_ms=0.0,
                tool_profile="live_augmentor",
                archetype=arch,
                session_id=sid,
                overrides={},
            )
            rd = json.loads(json.dumps(rec.__dict__))
            rd["capture_file_stage"] = st_idx
            rd["capture_file_stage_name"] = STAGES[st_idx]
            reqs_out.append(rd)
        if not reqs_out:
            continue
        auth_hits = sum(1 for r in reqs_out if r["has_auth_header"])
        auth_state = "anon" if auth_hits == 0 else ("user_auth" if auth_hits == len(reqs_out) else "mixed_auth_transition")
        out.append({
            "session_id": sid,
            "app": "juiceshop",
            "tool_profile": "live_augmentor",
            "payload_library": "live_augmentor",
            "archetype": arch,
            "auth_state": auth_state,
            "security_level": "default",
            "pacing_mode": "live_script",
            "num_requests": len(reqs_out),
            "peak_request_stage": max(r["request_stage"] for r in reqs_out),
            "requests": reqs_out,
        })
    return out


def _convert_mongodb_export(path: str, out_jsonl: str, out_audit: str) -> Dict[str, Any]:
    """Convert legacy MongoDB generated_http_sessions.json separately for transparent comparison."""
    if not os.path.exists(path):
        return {"found": False}
    rows = json.load(open(path, "r", encoding="utf-8"))
    grouped: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for r in rows:
        grouped[str(r.get("session_id", "unknown"))].append(r)

    sessions_out: List[Dict[str, Any]] = []
    for sid in sorted(grouped.keys()):
        items = sorted(grouped[sid], key=lambda x: int(x.get("request_number", 0)))
        reqs = []
        last_ts: Optional[float] = None
        for idx, it in enumerate(items):
            rq = it.get("request") or {}
            rp = it.get("response") or {}
            st_name = str(it.get("stage_label", "NORMAL")).upper()
            st_idx = STAGE_TO_INDEX.get(st_name, 0)
            hdrs = rq.get("headers") or {}
            rec, last_ts = _make_record(
                seq_idx=idx,
                ts=None,
                last_ts=last_ts,
                method=str(rq.get("method", "GET")).upper(),
                path=str(rq.get("path", "/")) or "/",
                query=str(rq.get("query", "")),
                raw_body=str(rq.get("body", "")),
                raw_headers=hdrs,
                status=int(rp.get("status", 0) or 0),
                resp_bytes_len=int(rp.get("length", 0) or 0),
                resp_text=str(it.get("response_preview", "") or ""),
                resp_headers={},
                latency_ms=float(it.get("response_time_ms", 0.0) or 0.0),
                tool_profile="mongodb_legacy",
                archetype="mongodb_legacy_gen",
                session_id=sid,
                overrides={},
            )
            rd = json.loads(json.dumps(rec.__dict__))
            rd["capture_file_stage"] = st_idx
            rd["capture_file_stage_name"] = STAGES[st_idx]
            reqs.append(rd)
        if not reqs:
            continue
        auth_hits = sum(1 for r in reqs if r["has_auth_header"])
        auth_state = "anon" if auth_hits == 0 else ("user_auth" if auth_hits == len(reqs) else "mixed_auth_transition")
        sessions_out.append({
            "session_id": sid,
            "app": "juiceshop",
            "tool_profile": "mongodb_legacy",
            "payload_library": "mongodb_legacy",
            "archetype": "mongodb_legacy_gen",
            "auth_state": auth_state,
            "security_level": "default",
            "pacing_mode": "legacy_generator",
            "num_requests": len(reqs),
            "peak_request_stage": max(r["request_stage"] for r in reqs),
            "requests": reqs,
        })

    with open(out_jsonl, "w", encoding="utf-8") as fh:
        for s in sessions_out:
            fh.write(json.dumps(s, ensure_ascii=False) + "\n")

    audit = run_audit(sessions_out)
    audit["note"] = (
        "Legacy MongoDB AttackDetection export (MultiStageAttack-SyntheticDataset/generated_http_sessions.json). "
        "Kept strictly SEPARATE from the primary real-capture corpus due to 100% GET methods and extreme reuse."
    )
    with open(out_audit, "w", encoding="utf-8") as fh:
        json.dump(audit, fh, indent=2)
    return {"found": True, "sessions": len(sessions_out), "requests": audit["total_requests"], "unique_requests": audit["unique_requests"], "reuse_ratio": audit["global_reuse_ratio"]}


def _build_splits_combined(sessions: List[Dict[str, Any]], seed: int = 20261226) -> Dict[str, Any]:
    rng = random.Random(seed)
    strata: Dict[Tuple[str, int], List[str]] = defaultdict(list)
    for s in sessions:
        peak = max((r["request_stage"] for r in s["requests"]), default=0)
        strata[(s["tool_profile"], peak)].append(s["session_id"])

    holdout: Dict[str, str] = {}
    folds_5: Dict[str, int] = {}
    for k in sorted(strata.keys()):
        ids = sorted(strata[k])
        rng.shuffle(ids)
        n = len(ids)
        n_test = max(1, round(n * 0.15)) if n >= 3 else 0
        n_val = max(1, round(n * 0.15)) if n >= 4 else 0
        for i, sid in enumerate(ids):
            if i < n_test:
                holdout[sid] = "test"
            elif i < n_test + n_val:
                holdout[sid] = "validation"
            else:
                holdout[sid] = "train"
            folds_5[sid] = i % 5

    # Strict leave-one-source-out (Burp XML set A vs. Project-Dataset Stage 2..4 vs. live_augmentor!)
    tools = sorted({s["tool_profile"] for s in sessions})
    loto = {}
    for held in tools:
        loto[held] = {s["session_id"]: ("test" if s["tool_profile"] == held else "train") for s in sessions}

    return {
        "seed": seed,
        "holdout_70_15_15": holdout,
        "holdout_overlap_audit": _split_overlap(sessions, holdout),
        "stratified_session_5fold": folds_5,
        "leave_one_tool_out": loto,
        "cross_app": {},
    }


def main() -> None:
    base = r"D:\Context-Aware AI Detection of Multi-Stage Injection Attacks"
    parser = argparse.ArgumentParser(description="Build clean combined corpus from ALL existing local datasets.")
    parser.add_argument("--sqlrequests", default=os.path.join(base, "MultiStageAttackDetector", "SQLrequests"))
    parser.add_argument("--extra-xml-root", default=os.path.join(base, "Project-Dataset"))
    parser.add_argument("--augmented-json", default=os.path.join(base, "MultiStageAttackDetector", "augmented_corpus.json"))
    parser.add_argument("--mongodb-json", default=os.path.join(base, "MultiStageAttack-SyntheticDataset", "generated_http_sessions.json"))
    parser.add_argument("--out-dir", default="data_combined")
    args = parser.parse_args()

    os.makedirs(args.out_dir, exist_ok=True)
    seen_hashes: Dict[str, str] = {}
    sessions: List[Dict[str, Any]] = []
    dropped_ext_total = 0
    dups_skipped = 0

    # 1. SQLrequests (62 Burp XMLs, external browser telemetry stripped!)
    for folder in sorted(os.listdir(args.sqlrequests)):
        fp = os.path.join(args.sqlrequests, folder)
        if not os.path.isdir(fp) or folder.lower() not in FOLDER_TO_STAGE:
            continue
        st_name, st_idx = FOLDER_TO_STAGE[folder.lower()]
        for fn in sorted(os.listdir(fp)):
            if not fn.lower().endswith(".xml"):
                continue
            sid = f"sqlreq_{folder.lower()}_{os.path.splitext(fn)[0]}"
            sr, drop_c, dup_c = _parse_burp_xml_scoped(
                os.path.join(fp, fn), "burp_sqlrequests", st_name, st_idx, sid, seen_hashes
            )
            dropped_ext_total += drop_c
            dups_skipped += dup_c
            if sr:
                sessions.append(sr)

    # 2. Project-Dataset/Stage_2_Fuzzing, Stage_3_Injection, Stage_4_Exploitation (30 additional XMLs!)
    for folder in ("Stage_2_Fuzzing", "Stage_3_Injection", "Stage_4_Exploitation"):
        fp = os.path.join(args.extra_xml_root, folder)
        if not os.path.isdir(fp):
            continue
        st_name, st_idx = FOLDER_TO_STAGE[folder.lower()]
        for fn in sorted(os.listdir(fp)):
            if not fn.lower().endswith(".xml"):
                continue
            sid = f"proj_{folder.lower()}_{os.path.splitext(fn)[0]}"
            sr, drop_c, dup_c = _parse_burp_xml_scoped(
                os.path.join(fp, fn), "burp_stage_extra", st_name, st_idx, sid, seen_hashes
            )
            dropped_ext_total += drop_c
            dups_skipped += dup_c
            if sr:
                sessions.append(sr)

    # 3. Live augmented_corpus.json (60 real Juice Shop sessions)
    aug_sessions = _load_augmented_corpus(args.augmented_json)
    sessions.extend(aug_sessions)

    sessions.sort(key=lambda s: (s["tool_profile"], s["session_id"]))
    all_path = os.path.join(args.out_dir, "all_sessions.jsonl")
    with open(all_path, "w", encoding="utf-8") as fh:
        for s in sessions:
            fh.write(json.dumps(s, ensure_ascii=False) + "\n")

    # Audit & splits for primary combined corpus
    audit = run_audit(sessions)
    audit["dropped_external_telemetry_requests"] = dropped_ext_total
    audit["duplicate_xml_files_skipped"] = dups_skipped
    splits = _build_splits_combined(sessions)

    with open(os.path.join(args.out_dir, "audit_report_v3.json"), "w", encoding="utf-8") as fh:
        json.dump(audit, fh, indent=2)
    with open(os.path.join(args.out_dir, "splits_v3.json"), "w", encoding="utf-8") as fh:
        json.dump(splits, fh, indent=2)

    # Export blinded 300-row sheet ready for genuine human verification (optional manual step)
    export_blinded_audit(sessions, args.out_dir, audit_size=300, seed=20261226)

    # 4. Legacy MongoDB export saved separately with full audit!
    mongo_summary = _convert_mongodb_export(
        args.mongodb_json,
        os.path.join(args.out_dir, "mongodb_legacy_sessions.jsonl"),
        os.path.join(args.out_dir, "mongodb_legacy_audit.json"),
    )

    build_report = {
        "primary_corpus": {
            "sessions": audit["total_sessions"],
            "requests": audit["total_requests"],
            "unique_requests": audit["unique_requests"],
            "reuse_ratio": audit["global_reuse_ratio"],
            "benign_only_sessions": audit["benign_only_sessions"],
            "sessions_by_source": audit["sessions_by_tool"],
            "dropped_external_telemetry_requests": dropped_ext_total,
            "duplicate_xml_files_skipped": dups_skipped,
            "header_cramers_v": audit["header_shortcut_cramers_v"],
            "warnings": audit["warnings"],
        },
        "mongodb_legacy_separate": mongo_summary,
    }
    with open(os.path.join(args.out_dir, "build_report.json"), "w", encoding="utf-8") as fh:
        json.dump(build_report, fh, indent=2)

    print("=== Combined Real Existing Corpus Built ===")
    print(f"Sessions: {audit['total_sessions']} (benign-only: {audit['benign_only_sessions']} / {audit['benign_only_session_pct']}%)")
    print(f"Sources:  {audit['sessions_by_tool']}")
    print(f"Requests: {audit['total_requests']} | Unique: {audit['unique_requests']} | Reuse: {audit['global_reuse_ratio']}x")
    print(f"Dropped external browser telemetry requests: {dropped_ext_total}")
    print(f"Header Cramér's V -> {audit['header_shortcut_cramers_v']}")
    for sn in STAGES:
        st = audit["per_stage_summary"][sn]
        print(f"  {sn:12s}: n={st['count']:4d} ({st['pct_of_corpus']:5.1f}%), uniq={st['unique_requests']:4d}, auth={st['has_auth_pct']:5.1f}%, sig={st['any_sig_pct']:5.1f}%, expl={st['confirmed_exploit_pct']:5.1f}%")
    print(f"\n=== Legacy MongoDB Export (saved separately) ===")
    print(f"  {mongo_summary}")


if __name__ == "__main__":
    main()
