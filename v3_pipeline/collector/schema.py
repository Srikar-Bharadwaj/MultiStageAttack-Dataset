"""
Canonical schema, loopback safety guard, credential scrubber, and deterministic
request-level ground-truth labelling rubric for the v3 multi-stage HTTP dataset.

Key design guarantees (addressing Scientific Reports peer-review feedback):
1. ZERO block stitching: every session is recorded live end-to-end against local
   Docker containers (OWASP Juice Shop on 127.0.0.1:9000, DVWA on 127.0.0.1:9001).
2. DUAL LABELS per HTTP transaction:
   - request_stage (0..4): what THIS specific request actually sends / achieves.
   - session_stage (0..4): the actor's active operational phase at time t.
   Background static/navigation requests inside an attack session receive
   request_stage = 0 (NORMAL), eliminating the file-level label noise of v2.
3. EVIDENCE-BACKED labeling: every request records `label_basis`, `attack_family`,
   `confirmed_exploit`, and safe response diagnostic flags (SQL error class,
   unescaped XSS reflection, auth-bypass JWT/session issuance, sensitive record
   exposure) without storing credentials or secrets.
4. TOOL & AUTH METADATA: every session records `app`, `tool_profile`,
   `payload_library`, `archetype`, and `auth_state` to enable strict
   tool-disjoint and cross-application evaluation splits.
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import unquote_plus, urlsplit

STAGES = ["NORMAL", "RECON", "FUZZING", "INJECTION", "EXPLOITATION"]
STAGE_TO_INDEX = {s: i for i, s in enumerate(STAGES)}

ALLOWED_HOSTS = {"127.0.0.1", "localhost"}
ALLOWED_PORTS = {9000, 9001, 9002}

SENSITIVE_HEADER_KEYS = {
    "cookie",
    "set-cookie",
    "authorization",
    "x-auth-token",
    "x-access-token",
    "proxy-authorization",
}

SENSITIVE_BODY_FIELDS = re.compile(
    r'("(?:password|passwd|pwd|pass|new|repeat|current|user_token)"\s*:\s*")([^"]*)(")',
    re.IGNORECASE,
)
SENSITIVE_FORM_FIELDS = re.compile(
    r"((?:^|&)(?:password|passwd|pwd|pass|password_new|password_conf|user_token)=)([^&]*)",
    re.IGNORECASE,
)

# ---- Response evidence detectors (app-agnostic!) ---------------------------------

SQL_ERROR_PATTERNS = [
    re.compile(r"SQLITE_ERROR", re.IGNORECASE),
    re.compile(r"syntax error", re.IGNORECASE),
    re.compile(r"unrecognized token", re.IGNORECASE),
    re.compile(r"You have an error in your SQL syntax", re.IGNORECASE),
    re.compile(r"mysqli?_(fetch|query|num_rows|error)", re.IGNORECASE),
    re.compile(r"MariaDB server version", re.IGNORECASE),
    re.compile(r"SQLSTATE\[", re.IGNORECASE),
    re.compile(r"ORA-\d{5}", re.IGNORECASE),
    re.compile(r"PostgreSQL.*ERROR", re.IGNORECASE),
    re.compile(r"ODBC.*Driver", re.IGNORECASE),
    re.compile(r"near \".*\": syntax", re.IGNORECASE),
    re.compile(r"no such column:", re.IGNORECASE),
    re.compile(r"number of columns", re.IGNORECASE),
    re.compile(r"UNION SELECT", re.IGNORECASE),
]

STACK_TRACE_PATTERNS = [
    re.compile(r"SequelizeDatabaseError", re.IGNORECASE),
    re.compile(r"node_modules/", re.IGNORECASE),
    re.compile(r"at\s+\S+\s+\(/.*:\d+:\d+\)"),
    re.compile(r"Fatal error:.*on line \d+", re.IGNORECASE),
    re.compile(r"Warning:.*on line \d+", re.IGNORECASE),
    re.compile(r"Parse error:.*on line \d+", re.IGNORECASE),
]

# Multi-token structured SQLi / XSS payload detectors for independent audit &
# sqlmap / proxy-captured request classification (kept broad and family-aware).
SQLI_PAYLOAD_RE = [
    re.compile(r"'\s*(?:or|and)\s+(?:'?\w+'?\s*=\s*'?\w+'?|\d+\s*[=<>!])", re.IGNORECASE),
    re.compile(r"\b(?:or|and)\s+\d+\s*=\s*\d+\b", re.IGNORECASE),
    re.compile(r"\bunion\s+(?:all\s+)?select\b", re.IGNORECASE),
    re.compile(r"\bselect\b.{1,100}?\bfrom\b", re.IGNORECASE | re.DOTALL),
    re.compile(r"\binformation_schema\b|\bsqlite_master\b|\bpg_tables\b", re.IGNORECASE),
    re.compile(r"\bsleep\s*\(|\bbenchmark\s*\(|\bwaitfor\s+delay\b|\bpg_sleep\s*\(", re.IGNORECASE),
    re.compile(r"\bextractvalue\s*\(|\bupdatexml\s*\(|\bgroup_concat\s*\(|\bconcat\s*\(", re.IGNORECASE),
    re.compile(r"\border\s+by\s+\d+\b|\bgroup\s+by\s+\d+\b", re.IGNORECASE),
    re.compile(r"\bhaving\s+\d+\s*=\s*\d+", re.IGNORECASE),
    re.compile(r"['\")\]]\s*(?:--|#|/\*)", re.IGNORECASE),
    re.compile(r";\s*(?:drop|insert|update|delete|select|alter)\b", re.IGNORECASE),
    re.compile(r"\b(?:char|unhex|hex|ascii|substring|substr|mid|load_file)\s*\(", re.IGNORECASE),
    re.compile(r"['\"]\s*\|\|\s*['\"]", re.IGNORECASE),
]

XSS_PAYLOAD_RE = [
    re.compile(r"<\s*script\b", re.IGNORECASE),
    re.compile(r"javascript\s*:", re.IGNORECASE),
    re.compile(r"\bon(?:error|load|mouseover|focus|click|input|toggle|animationstart)\s*=", re.IGNORECASE),
    re.compile(r"<\s*(?:img|svg|iframe|body|details|object|embed|math|video|audio)\b[^>]{0,80}(?:src|on\w+|data|href)\s*=", re.IGNORECASE),
    re.compile(r"<\s*svg\s*/\s*onload", re.IGNORECASE),
    re.compile(r"\balert\s*\(|\bconfirm\s*\(|\bprompt\s*\(", re.IGNORECASE),
    re.compile(r"document\.(?:cookie|domain|write|location)", re.IGNORECASE),
]


def assert_loopback_target(url: str) -> None:
    """Strictly refuse any network request outside allowed local Docker containers."""
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https"):
        raise RuntimeError(f"Blocked non-HTTP scheme: {url}")
    if parts.hostname not in ALLOWED_HOSTS:
        raise RuntimeError(f"Blocked non-loopback host: {url}")
    port = parts.port or (443 if parts.scheme == "https" else 80)
    if port not in ALLOWED_PORTS:
        raise RuntimeError(f"Blocked non-testbed port {port}: {url}")


def scrub_headers(headers: Dict[str, str]) -> Tuple[Dict[str, str], bool, bool, bool]:
    """
    Redact credential-bearing headers while preserving safe presence booleans.
    Returns: (scrubbed_headers, has_auth_header, has_cookie, has_x_user_email)
    """
    cleaned: Dict[str, str] = {}
    has_auth = False
    has_cookie = False
    has_x_email = False
    for k, v in (headers or {}).items():
        lk = k.lower().strip()
        if lk == "authorization":
            has_auth = True
            cleaned[k] = "[REDACTED]"
        elif lk in ("cookie", "set-cookie"):
            has_cookie = True
            cleaned[k] = "[REDACTED]"
        elif lk in SENSITIVE_HEADER_KEYS:
            cleaned[k] = "[REDACTED]"
        else:
            if lk == "x-user-email":
                has_x_email = True
            cleaned[k] = str(v)[:300]
    return cleaned, has_auth, has_cookie, has_x_email


def scrub_body(body: str, max_len: int = 2048) -> str:
    """Redact plaintext passwords / CSRF tokens inside JSON or form bodies."""
    if not body:
        return ""
    s = body[:max_len]
    s = SENSITIVE_BODY_FIELDS.sub(r"\1[REDACTED]\3", s)
    s = SENSITIVE_FORM_FIELDS.sub(r"\1[REDACTED]", s)
    return s


def double_unquote(text: str) -> str:
    """Decode up to two layers of URL encoding for payload inspection."""
    once = unquote_plus(text or "")
    twice = unquote_plus(once)
    return twice


def inspect_payload_signals(path: str, query: str, body: str, headers: Dict[str, str]) -> Dict[str, Any]:
    """Detect structured SQLi/XSS syntax across URL (double-decoded), body, and non-echo headers.

    NOTE: `X-User-Email` is intentionally excluded because OWASP Juice Shop echoes
    authenticated session emails verbatim on every subsequent benign GET/POST after
    login; scanning it falsely stamped 335 benign requests (56.7% of pre-fix INJECTION
    labels) as active SQLi payloads. `Referer` is kept strictly for non-origin probes.
    """
    decoded_url = double_unquote(f"{path}?{query}")
    decoded_body = double_unquote(body or "")
    header_probe = " ".join(
        str(v) for k, v in (headers or {}).items()
        if k.lower() == "referer"
    )
    blob = f"{decoded_url}\n{decoded_body}\n{header_probe}"
    sqli_hits = sum(1 for p in SQLI_PAYLOAD_RE if p.search(blob))
    xss_hits = sum(1 for p in XSS_PAYLOAD_RE if p.search(blob))
    return {
        "sqli_sig_count": sqli_hits,
        "xss_sig_count": xss_hits,
        "has_sqli_sig": sqli_hits > 0,
        "has_xss_sig": xss_hits > 0,
    }


def inspect_response_evidence(
    status: int,
    resp_text: str,
    resp_headers: Dict[str, str],
    content_type: str = "",
) -> Dict[str, Any]:
    """Extract safe, non-secret diagnostic categories from the actual HTTP response."""
    text = resp_text or ""
    sql_err = any(p.search(text) for p in SQL_ERROR_PATTERNS)
    stack_trace = any(p.search(text) for p in STACK_TRACE_PATTERNS)
    is_json = "json" in (content_type or "").lower()
    is_html = "html" in (content_type or "").lower()
    sql_err_type = "none"
    if re.search(r"SQLITE_ERROR|no such column|unrecognized token|sqlite", text, re.IGNORECASE):
        sql_err_type = "sqlite"
    elif re.search(r"mysql|MariaDB|You have an error in your SQL syntax", text, re.IGNORECASE):
        sql_err_type = "mysql"
    elif re.search(r"PostgreSQL|pg_", text, re.IGNORECASE):
        sql_err_type = "postgres"
    elif sql_err:
        sql_err_type = "generic_sql"
    elif stack_trace:
        sql_err_type = "stack_trace"

    # Safe short redacted response snippet for human audit (never store cookies/JWTs/passwords)
    has_jwt = bool(re.search(r'"token"\s*:\s*"eyJ', text))
    has_user_dump = bool(
        re.search(r'"email"\s*:\s*"[^"]+@[^"]+"', text) and len(re.findall(r'"email"\s*:', text)) >= 2
    ) or bool(re.search(r"First name:.*Surname:", text, re.IGNORECASE | re.DOTALL))
    has_hash_dump = bool(re.search(r"\b[0-9a-f]{32}\b", text))  # md5 hash leak (DVWA/JuiceShop)
    has_admin_config = bool(re.search(r'"application"\s*:\s*\{|"server"\s*:\s*\{', text))
    has_db_schema_dump = bool(
        re.search(r"information_schema|sqlite_master|dvwa\.users|CREATE TABLE", text, re.IGNORECASE)
    )
    has_xss_reflected = bool(
        is_html and re.search(r"<script[^>]*>.*?(alert|confirm|prompt)|onerror\s*=\s*['\"]?alert|<svg/onload=", text, re.IGNORECASE | re.DOTALL)
    )

    return {
        "has_sql_error": sql_err,
        "has_stack_trace": stack_trace,
        "error_category": sql_err_type,
        "is_json": is_json,
        "is_html": is_html,
        "has_jwt_issued": has_jwt,
        "has_user_dump": has_user_dump,
        "has_hash_dump": has_hash_dump,
        "has_admin_config": has_admin_config,
        "has_db_schema_dump": has_db_schema_dump,
        "has_xss_reflected": has_xss_reflected,
    }


@dataclass
class HttpRecord:
    seq_index: int
    timestamp: float
    inter_arrival_s: float
    method: str
    path: str
    query: str
    body: str
    headers: Dict[str, str]
    user_agent: str
    has_auth_header: bool
    has_cookie: bool
    has_x_user_email: bool
    status: int
    response_length: int
    content_type: str
    # Response diagnostics (safe, non-secret)
    has_sql_error: bool
    has_stack_trace: bool
    error_category: str
    response_latency_ms: float
    # Dual ground truth labels
    request_stage: int
    request_stage_name: str
    session_stage: int
    session_stage_name: str
    attack_family: str
    confirmed_exploit: bool
    label_basis: str
    # Audit helpers
    sqli_sig_count: int
    xss_sig_count: int
    resp_preview: str = ""


@dataclass
class SessionRecord:
    session_id: str
    app: str                        # "juiceshop" | "dvwa"
    tool_profile: str               # "httpx_a" | "scanner_b" | "fuzz_c" | "playwright" | "sqlmap"
    payload_library: str            # "A" | "B" | "fuzz" | "sqlmap" | "browser" | "benign"
    archetype: str                  # "benign_casual" | "benign_hard" | "recon_only" | "recon_fuzz" | "full_sqli" | "full_xss" | "opportunistic" | "sqlmap_campaign" | "benign_admin"
    auth_state: str                 # "anon" | "user_auth" | "admin_auth" | "mixed_auth_transition"
    security_level: str             # "default" (juiceshop) | "low" | "medium" (dvwa)
    pacing_mode: str                # "fast_auto" | "moderate_auto" | "browser_paced" | "sqlmap_native"
    requests: List[HttpRecord] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "session_id": self.session_id,
            "app": self.app,
            "tool_profile": self.tool_profile,
            "payload_library": self.payload_library,
            "archetype": self.archetype,
            "auth_state": self.auth_state,
            "security_level": self.security_level,
            "pacing_mode": self.pacing_mode,
            "num_requests": len(self.requests),
            "peak_request_stage": max((r.request_stage for r in self.requests), default=0),
            "requests": [asdict(r) for r in self.requests],
        }


def sanitize_preview(text: str, max_len: int = 240) -> str:
    """Create a short, credential-free response preview for human audit review."""
    if not text:
        return ""
    s = re.sub(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*", "[JWT_REDACTED]", text)
    s = re.sub(r"\s+", " ", s).strip()
    return s[:max_len]


def append_session_jsonl(path: str, session: SessionRecord) -> None:
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(session.to_dict(), ensure_ascii=False) + "\n")
