"""
Unified defensive capture ingester for the v3 multi-stage HTTP dataset.

Supports three raw capture formats placed under raw_captures/<app>/<tool_profile>/:
  1. Burp Suite XML exports (.xml)
  2. Standard HTTP Archive files (.har — Browser DevTools, Playwright, OWASP ZAP)
  3. Session JSONL exports (.jsonl — written by collector.proxy_cli or custom logger)

Optional sidecar metadata file per capture (<stem>.meta.json) may specify:
  app, tool_profile, payload_library, archetype, auth_state, security_level,
  pacing_mode, operator_id, notes.

Optional human/operator override annotations CSV (--annotations-csv) with columns:
  session_id, seq_index, request_stage[, session_stage, label_basis, attack_family]
  When provided, explicit verified labels override the automated rubric.

Design guarantees:
- Strict credential redaction (Cookie, Set-Cookie, Authorization, tokens, passwords).
- Safe XML parsing (rejects files declaring <!ENTITY).
- Exact SHA-256 deduplication of raw capture files (prevents silent re-export duplicates).
- Flags any captured target host outside {127.0.0.1, localhost} for review.
- Preserves real capture timestamps and real inter-arrival times.
"""

from __future__ import annotations

import argparse
import base64
import csv
import hashlib
import json
import os
import re
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from .recording_proxy import classify_proxied_request
from .schema import (
    ALLOWED_HOSTS,
    HttpRecord,
    STAGES,
    SessionRecord,
    inspect_payload_signals,
    inspect_response_evidence,
    sanitize_preview,
    scrub_body,
    scrub_headers,
)

_MONTHS = {
    m: i + 1
    for i, m in enumerate(
        ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
    )
}
_BURP_TIME_RE = re.compile(
    r"^\w{3}\s+(\w{3})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s+\S+\s+(\d{4})$"
)
_STATIC_EXT_RE = re.compile(r"\.(?:css|js|png|jpg|jpeg|gif|svg|woff2?|ico|map|webp)$", re.IGNORECASE)
_VALID_AUTH_STATES = {"anon", "user_auth", "admin_auth", "mixed_auth_transition"}


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _parse_burp_time(text: str) -> Optional[float]:
    m = _BURP_TIME_RE.match((text or "").strip())
    if not m:
        return None
    mon, day, hh, mm, ss, year = m.groups()
    if mon not in _MONTHS:
        return None
    try:
        dt = datetime(int(year), _MONTHS[mon], int(day), int(hh), int(mm), int(ss), tzinfo=timezone.utc)
        return dt.timestamp()
    except ValueError:
        return None


def _parse_iso_time(text: str) -> Optional[float]:
    if not text:
        return None
    s = text.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(s).timestamp()
    except ValueError:
        return None


def _decode_burp_node(node: Optional[ET.Element]) -> str:
    if node is None or node.text is None:
        return ""
    if (node.get("base64") or "").lower() == "true":
        try:
            return base64.b64decode(node.text).decode("utf-8", errors="ignore")
        except Exception:
            return ""
    return node.text


def _split_http_message(raw: str) -> Tuple[str, Dict[str, str], str]:
    """Split a raw HTTP request or response blob into (start_line, headers, body)."""
    normalized = (raw or "").replace("\r\n", "\n")
    head, _, body = normalized.partition("\n\n")
    lines = head.split("\n")
    start_line = lines[0].strip() if lines else ""
    headers: Dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip()] = v.strip()
    return start_line, headers, body


def _infer_meta_from_path(filepath: str, root: str) -> Dict[str, str]:
    """Infer app, tool_profile, archetype, auth_state, session_id from path and optional .meta.json."""
    rel = os.path.relpath(filepath, root)
    parts = rel.replace("\\", "/").split("/")
    filename = parts[-1]
    stem = os.path.splitext(filename)[0]

    app = parts[0].lower() if len(parts) >= 3 else "unknown_app"
    tool_profile = parts[1].lower() if len(parts) >= 3 else (parts[0].lower() if len(parts) == 2 else "unknown_tool")

    # Optional naming pattern: <archetype>__<auth_state>__<session_slug>
    chunks = stem.split("__")
    if len(chunks) >= 3:
        archetype = chunks[0].lower()
        auth_state = chunks[1].lower()
        session_id = "__".join(chunks[2:])
    elif len(chunks) == 2:
        archetype = chunks[0].lower()
        auth_state = chunks[1].lower() if chunks[1].lower() in _VALID_AUTH_STATES else "unspecified"
        session_id = f"{app}_{tool_profile}_{stem}"
    else:
        archetype = "unspecified"
        auth_state = "unspecified"
        session_id = f"{app}_{tool_profile}_{stem}"

    meta: Dict[str, str] = {
        "session_id": session_id,
        "app": app,
        "tool_profile": tool_profile,
        "payload_library": "unspecified",
        "archetype": archetype,
        "auth_state": auth_state,
        "security_level": "default",
        "pacing_mode": "unknown",
        "operator_id": "unspecified",
    }

    sidecar = os.path.join(os.path.dirname(filepath), f"{stem}.meta.json")
    if os.path.exists(sidecar):
        try:
            with open(sidecar, "r", encoding="utf-8") as fh:
                loaded = json.load(fh)
            for k in meta:
                if loaded.get(k):
                    meta[k] = str(loaded[k])
        except (OSError, json.JSONDecodeError):
            pass

    return meta


def _check_host_warning(host_hdr: str, url_str: str, warnings: List[str], src: str) -> None:
    candidate = ""
    if url_str:
        candidate = (urlsplit(url_str).hostname or "").lower()
    if not candidate and host_hdr:
        candidate = host_hdr.split(":")[0].strip().lower()
    if candidate and candidate not in ALLOWED_HOSTS:
        warnings.append(f"non_loopback_host:{src}:{candidate}")


def _make_record(
    seq_idx: int,
    ts: Optional[float],
    last_ts: Optional[float],
    method: str,
    path: str,
    query: str,
    raw_body: str,
    raw_headers: Dict[str, str],
    status: int,
    resp_bytes_len: int,
    resp_text: str,
    resp_headers: Dict[str, str],
    latency_ms: float,
    tool_profile: str,
    archetype: str,
    session_id: str,
    overrides: Dict[Tuple[str, int], Dict[str, Any]],
) -> Tuple[HttpRecord, Optional[float]]:
    content_type = ""
    for k, v in (resp_headers or {}).items():
        if k.lower() == "content-type":
            content_type = v
            break

    clean_hdrs, has_auth, has_cookie, has_xmail = scrub_headers(raw_headers)
    sig = inspect_payload_signals(path, query, raw_body, raw_headers)
    ev = inspect_response_evidence(status, resp_text, resp_headers, content_type)

    # Determine initial evidence-based dual labels
    if archetype.startswith("benign"):
        if _STATIC_EXT_RE.search(path):
            r_stage, s_stage, fam, conf, basis = 0, 0, "none", False, "benign_static_asset"
        elif archetype == "benign_hard":
            r_stage, s_stage, fam, conf, basis = 0, 0, "none", False, "benign_hard_verified_session"
        else:
            r_stage, s_stage, fam, conf, basis = 0, 0, "none", False, "benign_verified_session"
    else:
        r_stage, s_stage, fam, conf, basis = classify_proxied_request(
            method=method,
            path=path,
            query=query,
            body=raw_body,
            headers=raw_headers,
            status=status,
            resp_text=resp_text,
            resp_headers=resp_headers,
            content_type=content_type,
            tool_tag=tool_profile,
        )

    # Explicit operator/human annotation override always wins
    ov = overrides.get((session_id, seq_idx))
    if ov is not None:
        r_stage = int(ov["request_stage"])
        if ov.get("session_stage") not in (None, ""):
            s_stage = int(ov["session_stage"])
        else:
            s_stage = max(s_stage, r_stage)
        fam = ov.get("attack_family") or fam
        basis = ov.get("label_basis") or "manual_override"
        if "confirmed_exploit" in ov and ov["confirmed_exploit"] not in (None, ""):
            conf = str(ov["confirmed_exploit"]).lower() in ("true", "1", "yes")

    # Real timing calculation
    if ts is None:
        eff_ts = 0.0
        ia = 0.0
        new_last = last_ts
    else:
        eff_ts = ts
        ia = 0.0 if last_ts is None else max(0.0, ts - last_ts)
        new_last = ts

    user_agent = ""
    for k, v in (raw_headers or {}).items():
        if k.lower() == "user-agent":
            user_agent = str(v)[:180]
            break

    rec = HttpRecord(
        seq_index=seq_idx,
        timestamp=round(eff_ts, 4),
        inter_arrival_s=round(ia, 4),
        method=method.upper(),
        path=path or "/",
        query=query or "",
        body=scrub_body(raw_body),
        headers=clean_hdrs,
        user_agent=user_agent,
        has_auth_header=has_auth,
        has_cookie=has_cookie,
        has_x_user_email=has_xmail,
        status=int(status),
        response_length=int(resp_bytes_len),
        content_type=content_type[:100],
        has_sql_error=ev["has_sql_error"],
        has_stack_trace=ev["has_stack_trace"],
        error_category=ev["error_category"],
        response_latency_ms=round(float(latency_ms), 2),
        request_stage=r_stage,
        request_stage_name=STAGES[r_stage],
        session_stage=s_stage,
        session_stage_name=STAGES[s_stage],
        attack_family=fam,
        confirmed_exploit=conf,
        label_basis=basis,
        sqli_sig_count=sig["sqli_sig_count"],
        xss_sig_count=sig["xss_sig_count"],
        resp_preview=sanitize_preview(resp_text),
    )
    return rec, new_last


def _parse_burp_xml(
    filepath: str,
    meta: Dict[str, str],
    overrides: Dict[Tuple[str, int], Dict[str, Any]],
    warnings: List[str],
) -> Optional[SessionRecord]:
    with open(filepath, "rb") as fh:
        head = fh.read(4096)
    if b"<!ENTITY" in head:
        warnings.append(f"rejected_xml_entity:{filepath}")
        return None
    root_el = ET.parse(filepath).getroot()
    records: List[HttpRecord] = []
    last_ts: Optional[float] = None
    missing_ts = 0

    for item in root_el.findall("item"):
        raw_req = _decode_burp_node(item.find("request"))
        start_line, req_headers, req_body = _split_http_message(raw_req)
        parts = start_line.split()
        if not parts:
            continue
        method = parts[0].upper()
        target = parts[1] if len(parts) > 1 else (item.findtext("path") or "/")
        sp = urlsplit(target)
        path = sp.path or "/"
        query = sp.query

        url_text = item.findtext("url") or ""
        host_hdr = next((v for k, v in req_headers.items() if k.lower() == "host"), "")
        _check_host_warning(host_hdr, url_text, warnings, filepath)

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
        if ts is None:
            missing_ts += 1

        rec, last_ts = _make_record(
            seq_idx=len(records),
            ts=ts,
            last_ts=last_ts,
            method=method,
            path=path,
            query=query,
            raw_body=req_body,
            raw_headers=req_headers,
            status=status,
            resp_bytes_len=rlen,
            resp_text=resp_body,
            resp_headers=resp_headers,
            latency_ms=0.0,
            tool_profile=meta["tool_profile"],
            archetype=meta["archetype"],
            session_id=meta["session_id"],
            overrides=overrides,
        )
        records.append(rec)

    if missing_ts:
        warnings.append(f"missing_timestamps:{filepath}:{missing_ts}/{len(records)}")
    if not records:
        return None
    return SessionRecord(
        session_id=meta["session_id"],
        app=meta["app"],
        tool_profile=meta["tool_profile"],
        payload_library=meta["payload_library"],
        archetype=meta["archetype"],
        auth_state=meta["auth_state"],
        security_level=meta["security_level"],
        pacing_mode=meta["pacing_mode"],
        requests=records,
    )


def _parse_har(
    filepath: str,
    meta: Dict[str, str],
    overrides: Dict[Tuple[str, int], Dict[str, Any]],
    warnings: List[str],
) -> Optional[SessionRecord]:
    with open(filepath, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    entries = (data.get("log") or {}).get("entries") or []
    records: List[HttpRecord] = []
    last_ts: Optional[float] = None

    for entry in entries:
        req = entry.get("request") or {}
        resp = entry.get("response") or {}
        method = (req.get("method") or "").upper()
        url_str = req.get("url") or ""
        if not method or not url_str:
            continue
        sp = urlsplit(url_str)
        req_headers = {h["name"]: h.get("value", "") for h in (req.get("headers") or []) if h.get("name")}
        host_hdr = next((v for k, v in req_headers.items() if k.lower() == "host"), "")
        _check_host_warning(host_hdr, url_str, warnings, filepath)

        post_data = req.get("postData") or {}
        req_body = post_data.get("text") or ""
        if not req_body and post_data.get("params"):
            req_body = "&".join(f"{p.get('name', '')}={p.get('value', '')}" for p in post_data["params"])

        resp_headers = {h["name"]: h.get("value", "") for h in (resp.get("headers") or []) if h.get("name")}
        content_obj = resp.get("content") or {}
        resp_text = content_obj.get("text") or ""
        if (content_obj.get("encoding") or "").lower() == "base64" and resp_text:
            try:
                resp_text = base64.b64decode(resp_text).decode("utf-8", errors="ignore")
            except Exception:
                resp_text = ""

        rlen = content_obj.get("size")
        if rlen is None or rlen < 0:
            rlen = resp.get("bodySize") or len(resp_text.encode("utf-8", errors="ignore"))
        if rlen < 0:
            rlen = len(resp_text.encode("utf-8", errors="ignore"))

        ts = _parse_iso_time(entry.get("startedDateTime") or "")
        lat_ms = float(entry.get("time") or 0.0)
        if lat_ms < 0:
            lat_ms = 0.0

        rec, last_ts = _make_record(
            seq_idx=len(records),
            ts=ts,
            last_ts=last_ts,
            method=method,
            path=sp.path or "/",
            query=sp.query,
            raw_body=req_body,
            raw_headers=req_headers,
            status=int(resp.get("status") or 0),
            resp_bytes_len=int(rlen),
            resp_text=resp_text,
            resp_headers=resp_headers,
            latency_ms=lat_ms,
            tool_profile=meta["tool_profile"],
            archetype=meta["archetype"],
            session_id=meta["session_id"],
            overrides=overrides,
        )
        records.append(rec)

    if not records:
        return None
    return SessionRecord(
        session_id=meta["session_id"],
        app=meta["app"],
        tool_profile=meta["tool_profile"],
        payload_library=meta["payload_library"],
        archetype=meta["archetype"],
        auth_state=meta["auth_state"],
        security_level=meta["security_level"],
        pacing_mode=meta["pacing_mode"],
        requests=records,
    )


def _parse_jsonl(
    filepath: str,
    meta: Dict[str, str],
    overrides: Dict[Tuple[str, int], Dict[str, Any]],
    warnings: List[str],
) -> List[SessionRecord]:
    out: List[SessionRecord] = []
    with open(filepath, "r", encoding="utf-8-sig") as fh:
        for line_no, line in enumerate(fh, start=1):
            line = line.strip()
            if not line:
                continue
            obj = json.loads(line)
            sid = str(obj.get("session_id") or f"{meta['session_id']}_L{line_no}")
            app = str(obj.get("app") or meta["app"]).lower()
            tool = str(obj.get("tool_profile") or meta["tool_profile"]).lower()
            plib = str(obj.get("payload_library") or meta["payload_library"])
            arch = str(obj.get("archetype") or meta["archetype"]).lower()
            auth = str(obj.get("auth_state") or meta["auth_state"]).lower()
            sec = str(obj.get("security_level") or meta["security_level"]).lower()
            pacing = str(obj.get("pacing_mode") or meta["pacing_mode"]).lower()

            reqs_raw = obj.get("requests") or []
            records: List[HttpRecord] = []
            last_ts: Optional[float] = None
            for idx, r in enumerate(reqs_raw):
                hdrs = r.get("headers") or {}
                host_hdr = next((v for k, v in hdrs.items() if k.lower() == "host"), "")
                _check_host_warning(host_hdr, "", warnings, filepath)
                clean_hdrs, has_auth, has_cookie, has_xmail = scrub_headers(hdrs)
                # Preserve existing boolean flags if proxy already scrubbed headers
                has_auth = bool(r.get("has_auth_header", has_auth))
                has_cookie = bool(r.get("has_cookie", has_cookie))
                has_xmail = bool(r.get("has_x_user_email", has_xmail))

                ts = float(r["timestamp"]) if r.get("timestamp") is not None else None
                ia = float(r["inter_arrival_s"]) if r.get("inter_arrival_s") is not None else (
                    0.0 if (ts is None or last_ts is None) else max(0.0, ts - last_ts)
                )
                if ts is not None:
                    last_ts = ts

                r_stage = int(r.get("request_stage", 0))
                s_stage = int(r.get("session_stage", r_stage))
                fam = str(r.get("attack_family", "none"))
                conf = bool(r.get("confirmed_exploit", False))
                basis = str(r.get("label_basis", "source_jsonl"))

                ov = overrides.get((sid, idx))
                if ov is not None:
                    r_stage = int(ov["request_stage"])
                    s_stage = int(ov["session_stage"]) if ov.get("session_stage") not in (None, "") else max(s_stage, r_stage)
                    fam = ov.get("attack_family") or fam
                    basis = ov.get("label_basis") or "manual_override"
                    if "confirmed_exploit" in ov and ov["confirmed_exploit"] not in (None, ""):
                        conf = str(ov["confirmed_exploit"]).lower() in ("true", "1", "yes")

                records.append(
                    HttpRecord(
                        seq_index=idx,
                        timestamp=round(ts if ts is not None else 0.0, 4),
                        inter_arrival_s=round(ia, 4),
                        method=str(r.get("method", "GET")).upper(),
                        path=str(r.get("path", "/")) or "/",
                        query=str(r.get("query", "")),
                        body=scrub_body(str(r.get("body", ""))),
                        headers=clean_hdrs,
                        user_agent=str(r.get("user_agent", hdrs.get("User-Agent", "")))[:180],
                        has_auth_header=has_auth,
                        has_cookie=has_cookie,
                        has_x_user_email=has_xmail,
                        status=int(r.get("status", 0)),
                        response_length=int(r.get("response_length", 0)),
                        content_type=str(r.get("content_type", ""))[:100],
                        has_sql_error=bool(r.get("has_sql_error", False)),
                        has_stack_trace=bool(r.get("has_stack_trace", False)),
                        error_category=str(r.get("error_category", "none")),
                        response_latency_ms=round(float(r.get("response_latency_ms", 0.0)), 2),
                        request_stage=r_stage,
                        request_stage_name=STAGES[r_stage],
                        session_stage=s_stage,
                        session_stage_name=STAGES[s_stage],
                        attack_family=fam,
                        confirmed_exploit=conf,
                        label_basis=basis,
                        sqli_sig_count=int(r.get("sqli_sig_count", 0)),
                        xss_sig_count=int(r.get("xss_sig_count", 0)),
                        resp_preview=sanitize_preview(str(r.get("resp_preview", ""))),
                    )
                )
            if records:
                out.append(
                    SessionRecord(
                        session_id=sid,
                        app=app,
                        tool_profile=tool,
                        payload_library=plib,
                        archetype=arch,
                        auth_state=auth,
                        security_level=sec,
                        pacing_mode=pacing,
                        requests=records,
                    )
                )
    return out


def _load_annotations(csv_path: Optional[str]) -> Dict[Tuple[str, int], Dict[str, Any]]:
    overrides: Dict[Tuple[str, int], Dict[str, Any]] = {}
    if not csv_path:
        return overrides
    with open(csv_path, "r", encoding="utf-8-sig") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            sid = (row.get("session_id") or "").strip()
            idx_raw = (row.get("seq_index") or "").strip()
            stage_raw = (row.get("request_stage") or "").strip()
            if not sid or idx_raw == "" or stage_raw == "":
                continue
            overrides[(sid, int(idx_raw))] = row
    return overrides


def ingest_directory(
    raw_root: str,
    out_dir: str,
    annotations_csv: Optional[str] = None,
) -> Dict[str, Any]:
    os.makedirs(out_dir, exist_ok=True)
    overrides = _load_annotations(annotations_csv)
    seen_hashes: Dict[str, str] = {}
    seen_session_ids: set[str] = set()
    skipped_duplicates: List[Dict[str, str]] = []
    warnings: List[str] = []
    parse_errors: List[Dict[str, str]] = []
    sessions: List[SessionRecord] = []

    if not os.path.isdir(raw_root):
        warnings.append(f"raw_root_missing:{os.path.abspath(raw_root)}")
    else:
        for dirpath, _, filenames in os.walk(raw_root):
            for fn in sorted(filenames):
                ext = os.path.splitext(fn)[1].lower()
                if ext not in (".xml", ".har", ".jsonl"):
                    continue
                fpath = os.path.join(dirpath, fn)
                digest = _sha256_file(fpath)
                if digest in seen_hashes:
                    skipped_duplicates.append({"file": fpath, "duplicate_of": seen_hashes[digest], "sha256": digest})
                    continue
                seen_hashes[digest] = fpath

                meta = _infer_meta_from_path(fpath, raw_root)
                try:
                    if ext == ".xml":
                        sr = _parse_burp_xml(fpath, meta, overrides, warnings)
                        parsed = [sr] if sr else []
                    elif ext == ".har":
                        sr = _parse_har(fpath, meta, overrides, warnings)
                        parsed = [sr] if sr else []
                    else:
                        parsed = _parse_jsonl(fpath, meta, overrides, warnings)
                except Exception as exc:
                    parse_errors.append({"file": fpath, "error": str(exc)})
                    continue

                for s in parsed:
                    # Guarantee unique session_id even across identically named files in different folders
                    if s.session_id in seen_session_ids:
                        s.session_id = f"{s.session_id}_{digest[:8]}"
                    seen_session_ids.add(s.session_id)
                    sessions.append(s)

    if not sessions:
        warnings.append(f"no_sessions_found_under:{os.path.abspath(raw_root)}")

    # Sort deterministically
    sessions.sort(key=lambda s: (s.app, s.tool_profile, s.session_id))

    # Write combined and per-app JSONL outputs
    all_path = os.path.join(out_dir, "all_sessions.jsonl")
    by_app: Dict[str, List[SessionRecord]] = defaultdict(list)
    with open(all_path, "w", encoding="utf-8") as fh:
        for s in sessions:
            fh.write(json.dumps(s.to_dict(), ensure_ascii=False) + "\n")
            by_app[s.app].append(s)

    app_files: Dict[str, str] = {}
    for app, app_sessions in sorted(by_app.items()):
        ap = os.path.join(out_dir, f"{app}_sessions.jsonl")
        with open(ap, "w", encoding="utf-8") as fh:
            for s in app_sessions:
                fh.write(json.dumps(s.to_dict(), ensure_ascii=False) + "\n")
        app_files[app] = ap

    report = {
        "raw_root": os.path.abspath(raw_root),
        "out_dir": os.path.abspath(out_dir),
        "total_sessions": len(sessions),
        "total_requests": sum(len(s.requests) for s in sessions),
        "sessions_by_app": {k: len(v) for k, v in sorted(by_app.items())},
        "sessions_by_tool": dict(Counter(s.tool_profile for s in sessions)),
        "sessions_by_archetype": dict(Counter(s.archetype for s in sessions)),
        "sessions_by_auth_state": dict(Counter(s.auth_state for s in sessions)),
        "skipped_duplicate_files": skipped_duplicates,
        "parse_errors": parse_errors,
        "warnings": sorted(set(warnings)),
        "annotations_loaded": len(overrides),
        "outputs": {"all": all_path, "by_app": app_files},
    }
    report_path = os.path.join(out_dir, "ingest_report.json")
    with open(report_path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="Ingest Burp XML, HAR, and proxy JSONL captures into unified v3 JSONL.")
    parser.add_argument("--raw-root", default="raw_captures", help="Directory containing <app>/<tool_profile>/ captures")
    parser.add_argument("--out-dir", default="data_v3", help="Output directory for unified JSONL files")
    parser.add_argument("--annotations-csv", default=None, help="Optional verified request-level annotations CSV")
    args = parser.parse_args()

    rep = ingest_directory(args.raw_root, args.out_dir, args.annotations_csv)
    print(f"Ingested {rep['total_sessions']} sessions ({rep['total_requests']} requests)")
    print(f"  By app:       {rep['sessions_by_app']}")
    print(f"  By tool:      {rep['sessions_by_tool']}")
    print(f"  By auth:      {rep['sessions_by_auth_state']}")
    print(f"  Duplicates skipped: {len(rep['skipped_duplicate_files'])}")
    print(f"  Parse errors:       {len(rep['parse_errors'])}")
    print(f"  Warnings:           {len(rep['warnings'])}")
    for w in rep["warnings"]:
        print(f"    WARNING: {w}")
    for e in rep["parse_errors"]:
        print(f"    ERROR:   {e}")


if __name__ == "__main__":
    main()
