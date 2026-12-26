"""
Lightweight loopback-only HTTP recording proxy for capturing traffic emitted by
independent third-party tools (such as sqlmap) with real timestamps, real server
responses, credential redaction, and deterministic per-request stage labelling.

Security guard: ONLY forwards to 127.0.0.1 / localhost on allowed testbed ports
(9000, 9001, 9002). Binds strictly to 127.0.0.1.
"""

from __future__ import annotations

import gzip
import http.client
import http.server
import json
import re
import socketserver
import threading
import time
import zlib
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import parse_qsl, urlsplit

from .schema import (
    HttpRecord,
    STAGES,
    assert_loopback_target,
    double_unquote,
    inspect_payload_signals,
    inspect_response_evidence,
    sanitize_preview,
    scrub_body,
    scrub_headers,
)


def classify_proxied_request(
    method: str,
    path: str,
    query: str,
    body: str,
    headers: Dict[str, str],
    status: int,
    resp_text: str,
    resp_headers: Dict[str, str],
    content_type: str,
    tool_tag: str = "sqlmap",
) -> tuple[int, int, str, bool, str]:
    """
    Deterministic request-level rubric for proxied third-party scanner traffic (e.g. sqlmap).
    Returns: (request_stage, session_stage, attack_family, confirmed_exploit, label_basis)
    """
    sig = inspect_payload_signals(path, query, body, headers)
    ev = inspect_response_evidence(status, resp_text, resp_headers, content_type)
    dec_blob = double_unquote(f"{path}?{query}\n{body}")

    # 1. Static asset / favicon / harmless root check
    if re.search(r"\.(?:css|js|png|jpg|jpeg|gif|svg|woff2?|ico|map)$", path, re.IGNORECASE):
        return 0, 1, "none", False, f"{tool_tag}_static_asset"

    # 2. Confirmed SQLi data extraction / schema dump / auth bypass
    if sig["has_sqli_sig"] and (ev["has_db_schema_dump"] or ev["has_hash_dump"] or ev["has_jwt_issued"]):
        return 4, 4, "sqli_exfil", True, f"{tool_tag}_confirmed_db_or_auth_exfil"
    if sig["has_sqli_sig"] and re.search(r"information_schema|sqlite_master|dvwa\.users|version\(\)|@@version|current_user|user\(\)|database\(\)", dec_blob, re.IGNORECASE) and status == 200 and not ev["has_sql_error"]:
        return 4, 4, "sqli_enum_exfil", True, f"{tool_tag}_schema_or_metadata_query_200"
    if re.search(r"FROM\s+users\b|password|email.*password", dec_blob, re.IGNORECASE) and sig["has_sqli_sig"] and status == 200 and ev["has_user_dump"]:
        return 4, 4, "sqli_user_dump", True, f"{tool_tag}_confirmed_user_dump"

    # 3. Structured SQLi / XSS payloads (boolean/union/time/error probes)
    if sig["has_sqli_sig"]:
        if re.search(r"sleep\s*\(|benchmark\s*\(|waitfor", dec_blob, re.IGNORECASE):
            fam = "sqli_blind_time"
        elif re.search(r"union\s+(?:all\s+)?select", dec_blob, re.IGNORECASE):
            fam = "sqli_union"
        elif re.search(r"extractvalue|updatexml|group_concat", dec_blob, re.IGNORECASE):
            fam = "sqli_error"
        else:
            fam = "sqli_boolean"
        basis = f"{tool_tag}_{fam}_sql_error" if ev["has_sql_error"] else f"{tool_tag}_{fam}_probe"
        return 3, 3, fam, False, basis

    if sig["has_xss_sig"]:
        if ev["has_xss_reflected"]:
            return 4, 4, "xss_reflected_exec", True, f"{tool_tag}_xss_reflected_unescaped"
        return 3, 3, "xss_reflected", False, f"{tool_tag}_xss_probe"

    # 4. Heuristic fuzzing (double-decoded, JSON-aware: ignores valid JSON braces/quotes,
    #    harmless JS Date cache-busters like ?d=Tue Jun 23 2026, and URL-encoded %20 digits!)
    _boundary_re = re.compile(r"^(?:-1|0|-?\d{5,}|null|nan|undefined|none|true|false)$", re.IGNORECASE)
    _fuzz_chars_re = re.compile(r"['\"`<>\\]|;|\$\(|\|\||&&|\.\./|\.\.\\|--|/\*|\*/|\bping\b", re.IGNORECASE)
    fuzz_hit = False
    bt = (body or "").strip()
    if bt.startswith("{") and bt.endswith("}"):
        try:
            obj = json.loads(bt)

            def _walk_val(v: Any) -> bool:
                if isinstance(v, dict):
                    return any(_walk_val(x) for x in v.values())
                if isinstance(v, list):
                    return any(_walk_val(x) for x in v)
                if v is None:
                    return True
                if isinstance(v, bool):
                    return False
                if isinstance(v, (int, float)):
                    return v < 0 or abs(v) >= 99999
                sv = double_unquote(str(v)).strip()
                return bool(_fuzz_chars_re.search(sv) or sv.lower() in ("null", "nan", "undefined", "inf"))

            fuzz_hit = _walk_val(obj)
        except Exception:
            fuzz_hit = status >= 400
    else:
        dec_b = double_unquote(body or "")
        if _fuzz_chars_re.search(dec_b) or status >= 500:
            fuzz_hit = True
    if not fuzz_hit:
        for pk, pv in parse_qsl(query or "", keep_blank_values=True):
            dpv = double_unquote(pv).strip()
            if pk.lower() == "d" and re.match(r"^(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s", dpv):
                continue
            if _fuzz_chars_re.search(dpv) or _boundary_re.match(dpv):
                fuzz_hit = True
                break
    if not fuzz_hit and status >= 500:
        fuzz_hit = True
    if fuzz_hit:
        if status >= 400 or ev["has_sql_error"]:
            return 2, 2, "fuzz_error_inducing", False, f"{tool_tag}_heuristic_fuzz_error_{status}"
        return 2, 2, "fuzz_boundary", False, f"{tool_tag}_heuristic_fuzz_probe"

    # 5. Baseline connectivity / parameter discovery / fingerprint requests
    if re.search(r"robots\.txt|sitemap|admin|phpinfo|config|backup|challenges|whoami|ftp|swagger|metrics", path, re.IGNORECASE):
        return 1, 1, "recon_endpoint", False, f"{tool_tag}_endpoint_probe"

    if tool_tag == "sqlmap":
        # sqlmap's initial clean request to measure baseline page length & stability
        return 1, 1, "recon_baseline", False, f"{tool_tag}_baseline_fingerprint"

    return 0, 0, "none", False, f"{tool_tag}_normal"


class RecordingProxyState:
    def __init__(self, tool_tag: str = "sqlmap", archetype: str = ""):
        self.lock = threading.Lock()
        self.records: List[HttpRecord] = []
        self.last_ts: Optional[float] = None
        self.tool_tag = tool_tag
        self.archetype = archetype.lower()

    def reset(self, tool_tag: Optional[str] = None, archetype: Optional[str] = None) -> None:
        with self.lock:
            self.records = []
            self.last_ts = None
            if tool_tag:
                self.tool_tag = tool_tag
            if archetype is not None:
                self.archetype = archetype.lower()

    def drain(self) -> List[HttpRecord]:
        with self.lock:
            out = list(self.records)
            self.records = []
            self.last_ts = None
            return out

    def add(self, rec: HttpRecord) -> None:
        with self.lock:
            self.records.append(rec)


class _ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def start_recording_proxy(port: int = 8888, tool_tag: str = "sqlmap", archetype: str = "") -> tuple[_ThreadedHTTPServer, RecordingProxyState]:
    state = RecordingProxyState(tool_tag=tool_tag, archetype=archetype)

    class ProxyHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            return  # silence console noise

        def _handle(self) -> None:
            target_url = self.path
            try:
                assert_loopback_target(target_url)
            except RuntimeError as exc:
                self.send_response(403)
                msg = str(exc).encode("utf-8")
                self.send_header("Content-Length", str(len(msg)))
                self.end_headers()
                self.wfile.write(msg)
                return

            parsed = urlsplit(target_url)
            host = parsed.hostname or "127.0.0.1"
            tport = parsed.port or 80
            rel_target = parsed.path or "/"
            if parsed.query:
                rel_target += "?" + parsed.query

            content_len = int(self.headers.get("Content-Length", 0) or 0)
            req_body_bytes = self.rfile.read(content_len) if content_len > 0 else b""
            req_headers = {k: v for k, v in self.headers.items() if k.lower() not in ("proxy-connection", "keep-alive")}
            req_headers["Connection"] = "close"

            t_start = time.time()
            conn = http.client.HTTPConnection(host, tport, timeout=15)
            try:
                conn.request(self.command, rel_target, body=req_body_bytes or None, headers=req_headers)
                resp = conn.getresponse()
                resp_bytes = resp.read()
                resp_status = resp.status
                resp_reason = resp.reason
                resp_hdrs = {k: v for k, v in resp.getheaders()}
            except Exception as exc:
                conn.close()
                self.send_response(502)
                msg = f"Proxy error: {exc}".encode("utf-8")
                self.send_header("Content-Length", str(len(msg)))
                self.end_headers()
                self.wfile.write(msg)
                return
            finally:
                conn.close()

            t_end = time.time()
            latency_ms = (t_end - t_start) * 1000.0

            # Forward response back to client (strip transfer-encoding chunked)
            self.send_response(resp_status, resp_reason)
            for k, v in resp_hdrs.items():
                if k.lower() in ("transfer-encoding", "connection", "content-length"):
                    continue
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(resp_bytes)))
            self.send_header("Connection", "close")
            self.end_headers()
            try:
                self.wfile.write(resp_bytes)
            except BrokenPipeError:
                pass

            # Record sanitized entry (decompress gzip/deflate for text inspection only; forward raw bytes untouched)
            content_type = resp_hdrs.get("Content-Type", resp_hdrs.get("content-type", ""))
            content_enc = resp_hdrs.get("Content-Encoding", resp_hdrs.get("content-encoding", "")).lower().strip()
            decode_bytes = resp_bytes
            if content_enc == "gzip":
                try:
                    decode_bytes = gzip.decompress(resp_bytes)
                except OSError:
                    decode_bytes = resp_bytes
            elif content_enc == "deflate":
                try:
                    decode_bytes = zlib.decompress(resp_bytes)
                except zlib.error:
                    try:
                        decode_bytes = zlib.decompress(resp_bytes, -zlib.MAX_WBITS)
                    except zlib.error:
                        decode_bytes = resp_bytes
            req_body_str = req_body_bytes.decode("utf-8", errors="ignore")
            resp_text = decode_bytes.decode("utf-8", errors="ignore")
            clean_hdrs, has_auth, has_cookie, has_xmail = scrub_headers(req_headers)
            sig = inspect_payload_signals(parsed.path or "/", parsed.query, req_body_str, req_headers)
            ev = inspect_response_evidence(resp_status, resp_text, resp_hdrs, content_type)
            if state.archetype.startswith("benign"):
                if re.search(r"\.(?:css|js|png|jpg|jpeg|gif|svg|woff2?|ico|map|webp)$", parsed.path or "/", re.IGNORECASE):
                    r_stage, s_stage, fam, confirmed, basis = 0, 0, "none", False, "benign_static_asset"
                elif state.archetype == "benign_hard":
                    r_stage, s_stage, fam, confirmed, basis = 0, 0, "none", False, "benign_hard_verified_session"
                else:
                    r_stage, s_stage, fam, confirmed, basis = 0, 0, "none", False, "benign_verified_session"
            else:
                r_stage, s_stage, fam, confirmed, basis = classify_proxied_request(
                    self.command.upper(),
                    parsed.path or "/",
                    parsed.query,
                    req_body_str,
                    req_headers,
                    resp_status,
                    resp_text,
                    resp_hdrs,
                    content_type,
                    tool_tag=state.tool_tag,
                )

            with state.lock:
                ia = 0.0 if state.last_ts is None else max(0.0, t_start - state.last_ts)
                state.last_ts = t_start
                seq_idx = len(state.records)
                state.records.append(
                    HttpRecord(
                        seq_index=seq_idx,
                        timestamp=round(t_start, 4),
                        inter_arrival_s=round(ia, 4),
                        method=self.command.upper(),
                        path=parsed.path or "/",
                        query=parsed.query,
                        body=scrub_body(req_body_str),
                        headers=clean_hdrs,
                        user_agent=str(req_headers.get("User-Agent", ""))[:180],
                        has_auth_header=has_auth,
                        has_cookie=has_cookie,
                        has_x_user_email=has_xmail,
                        status=resp_status,
                        response_length=len(resp_bytes),
                        content_type=content_type[:100],
                        has_sql_error=ev["has_sql_error"],
                        has_stack_trace=ev["has_stack_trace"],
                        error_category=ev["error_category"],
                        response_latency_ms=round(latency_ms, 2),
                        request_stage=r_stage,
                        request_stage_name=STAGES[r_stage],
                        session_stage=s_stage,
                        session_stage_name=STAGES[s_stage],
                        attack_family=fam,
                        confirmed_exploit=confirmed,
                        label_basis=basis,
                        sqli_sig_count=sig["sqli_sig_count"],
                        xss_sig_count=sig["xss_sig_count"],
                        resp_preview=sanitize_preview(resp_text),
                    )
                )

        def do_GET(self): self._handle()
        def do_POST(self): self._handle()
        def do_PUT(self): self._handle()
        def do_DELETE(self): self._handle()
        def do_HEAD(self): self._handle()
        def do_OPTIONS(self): self._handle()
        def do_PATCH(self): self._handle()

    server = _ThreadedHTTPServer(("127.0.0.1", port), ProxyHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, state
