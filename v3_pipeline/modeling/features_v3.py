"""
Clean, artifact-audited, strictly causal feature extractor (v3).

Key upgrades over v2 (addressing R1 #5, #6, #7 and R2 #5, #6, #8):
1. Single source of truth: SessionFeatureExtractorV3 runs identically online
   (one request at a time) and offline (whole session batch). A pytest test
   asserts byte-level numerical identity and zero future lookahead.
2. Explicit artifact ablation toggles:
   - `include_auth_headers`: toggles has_auth_header & has_cookie (OFF by default
     in the clean benchmark to prevent experimental-setup shortcuts!).
   - `include_identity_header`: OFF by default (X-User-Email was a capture
     artefact in v2; kept only for explicit shortcut-comparison ablation).
   - `include_position`: toggles log_request_index (prevents grammar-position
     shortcuts).
   - `include_timing`: toggles log_inter_arrival (use ON for real timestamps,
     OFF for ablation).
   - `include_context`: toggles all decaying causal window features (lets us
     build a TRULY stateless Tier-1 baseline vs. windowed Tier-2 & sequential Tier-3!).
3. Richer defensive lexical/structural & response features to separate
   Normal / Hard-Benign / Recon / Fuzzing / Injection / Exploitation:
   - Double-URL-decoded query/body Shannon entropy, quote/bracket/operator counts,
     URL-encoding density, SQL keyword token density, HTML/script tag indicators,
     max parameter value length, numeric/boundary indicators.
   - App-agnostic response diagnostics (status class, log response length,
     response length z-delta vs. session running mean, SQL error flag,
     stack-trace flag, error category one-hot).
"""

from __future__ import annotations

import math
import re
from collections import Counter, deque
from dataclasses import dataclass
from typing import Any, Deque, Dict, List, Optional, Tuple
from urllib.parse import parse_qsl, unquote_plus

RECENT_WINDOW = 8
DECAY = 0.6
ENUM_NORM = 6.0

# Defensive detection patterns (matched on double-URL-decoded text)
SQLI_DETECT_RE = [
    re.compile(r"'\s*(?:or|and)\s+(?:'?\w+'?\s*=\s*'?\w+'?|\d+\s*[=<>!])", re.IGNORECASE),
    re.compile(r"\bor\s+1\s*=\s*1\b|\band\s+1\s*=\s*1\b", re.IGNORECASE),
    re.compile(r"\bunion\s+(?:all\s+)?select\b", re.IGNORECASE),
    re.compile(r"\bselect\b.{1,80}?\bfrom\b", re.IGNORECASE | re.DOTALL),
    re.compile(r"\binformation_schema\b|\bsqlite_master\b|\bpg_tables\b", re.IGNORECASE),
    re.compile(r"\bsleep\s*\(|\bbenchmark\s*\(|\bwaitfor\s+delay\b|\bpg_sleep\s*\(", re.IGNORECASE),
    re.compile(r"\bextractvalue\s*\(|\bupdatexml\s*\(|\bgroup_concat\s*\(", re.IGNORECASE),
    re.compile(r"\border\s+by\s+\d+\b|\bhaving\s+\d+\s*=\s*\d+", re.IGNORECASE),
    re.compile(r"['\")\]]\s*(?:--|#|/\*)", re.IGNORECASE),
    re.compile(r";\s*(?:drop|insert|update|delete|select|alter)\b", re.IGNORECASE),
    re.compile(r"['\"]\s*\|\|\s*['\"]", re.IGNORECASE),
]
XSS_DETECT_RE = [
    re.compile(r"<\s*script\b", re.IGNORECASE),
    re.compile(r"javascript\s*:", re.IGNORECASE),
    re.compile(r"\bon(?:error|load|mouseover|focus|click|input|toggle)\s*=", re.IGNORECASE),
    re.compile(r"<\s*(?:img|svg|iframe|body|details|object|embed)\b[^>]{0,80}(?:src|on\w+|data|href)\s*=", re.IGNORECASE),
    re.compile(r"\balert\s*\(|\bconfirm\s*\(|\bprompt\s*\(", re.IGNORECASE),
    re.compile(r"document\.(?:cookie|domain|write|location)", re.IGNORECASE),
]
SQL_KEYWORDS_RE = re.compile(
    r"\b(?:select|union|from|where|and|or|order|group|having|limit|offset|sleep|benchmark|drop|insert|update|delete|information_schema|sqlite_master|concat|version|cast|char|hex)\b",
    re.IGNORECASE,
)
BOUNDARY_TOKENS = {"-1", "0", "-999", "999", "99999", "999999", "null", "nan", "undefined", "none", "true", "false"}
_NUMERIC_RE = re.compile(r"^-?\d+$")
_TRAILING_ID_RE = re.compile(r"-?\d+$")
_SPECIAL_RE = re.compile(r"[^A-Za-z0-9\s]")
_QUOTE_RE = re.compile(r"['\"`]")
_COMMENT_OP_RE = re.compile(r"--|/\*|\*/|;|#")
_STATIC_EXT_RE = re.compile(r"\.(?:css|js|png|jpg|jpeg|gif|svg|woff2?|ico|map|webp)$", re.IGNORECASE)
_RECON_PATH_RE = re.compile(r"robots\.txt|sitemap|phpinfo|backup|\.env|\.git|swagger|openapi|challenges|metrics|config|admin|ftp|whoami|debug|status", re.IGNORECASE)


@dataclass(frozen=True)
class FeatureConfig:
    include_context: bool = True
    include_auth_headers: bool = False      # OFF by default (artifact-free clean mode)
    include_identity_header: bool = False   # OFF by default (X-User-Email was v2 artefact)
    include_position: bool = False          # OFF by default (avoid session-index shortcut)
    include_timing: bool = True             # Keep real timestamps when valid

    def feature_names(self) -> List[str]:
        names = [
            # Morphology (request shape)
            "is_get", "is_post", "is_write", "is_static_asset",
            "path_depth", "has_query", "log_query_len", "log_body_len",
            "query_param_count", "max_param_val_len_log",
            "pct_encoded_ratio", "special_char_ratio", "payload_entropy",
            # Lexical / structural payload signals (defensive)
            "sqli_sig_frac", "xss_sig_frac", "sql_kw_density",
            "quote_count_log", "angle_bracket_count_log", "comment_or_semi_count_log",
            "numeric_query", "boundary_value", "traversal_hint",
            # App-agnostic endpoint sensitivity
            "admin_path", "api_path", "auth_path", "search_path", "recon_path_hint",
            # Response diagnostics (strictly for request t itself, after response returns)
            "status_2xx", "status_3xx", "status_4xx", "status_5xx",
            "log_resp_len", "has_sql_error", "has_stack_trace",
            "is_json_resp", "is_html_resp",
        ]
        if self.include_auth_headers:
            names.extend(["has_auth_header", "has_cookie"])
        if self.include_identity_header:
            names.append("has_x_user_email")
        if self.include_position:
            names.append("log_request_index")
        if self.include_timing:
            names.append("log_inter_arrival")
        if self.include_context:
            names.extend([
                "resp_len_delta_prev",
                "endpoint_diversity_recent",
                "path_diversity_recent",
                "error_rate_recent",
                "recon_rate_recent",
                "fuzz_signal_recent",
                "attack_pressure",
                "enum_pressure",
                "sql_err_pressure",
            ])
        return names


def _double_unquote(s: str) -> str:
    return unquote_plus(unquote_plus(s or ""))


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _normalize_path_template(path: str) -> str:
    parts = [p for p in (path or "/").split("/") if p]
    norm = ["{id}" if _TRAILING_ID_RE.match(p) else p for p in parts]
    return "/" + "/".join(norm)


def build_request_text(req: Dict[str, Any]) -> str:
    """Plain HTTP request text for the TF-IDF char n-gram baseline (Tier 1)."""
    method = str(req.get("method", "GET")).upper()
    path = _double_unquote(str(req.get("path", "/")))
    query = _double_unquote(str(req.get("query", "")))
    body = _double_unquote(str(req.get("body", "")))[:500]
    status = str(req.get("status", 0))
    return f"{method} {path}?{query} {body} [ST:{status}]"


class SessionFeatureExtractorV3:
    """Stateful, strictly causal per-session feature extractor."""

    def __init__(self, config: Optional[FeatureConfig] = None):
        self.config = config or FeatureConfig()
        self.reset()

    def reset(self) -> None:
        self._step = 0
        self._recent_paths: Deque[str] = deque(maxlen=RECENT_WINDOW)
        self._recent_vals: Deque[Tuple[str, str]] = deque(maxlen=RECENT_WINDOW)
        self._recent_errors: Deque[int] = deque(maxlen=RECENT_WINDOW)
        self._recent_recon: Deque[int] = deque(maxlen=RECENT_WINDOW)
        self._recent_fuzz: Deque[int] = deque(maxlen=RECENT_WINDOW)
        self._attack_pressure = 0.0
        self._enum_pressure = 0.0
        self._sql_err_pressure = 0.0
        self._resp_len_sum = 0.0
        self._resp_len_count = 0

    def extract(self, req: Dict[str, Any]) -> List[float]:
        method = str(req.get("method", "GET")).upper()
        path = str(req.get("path", "/") or "/")
        query = str(req.get("query", "") or "")
        body = str(req.get("body", "") or "")
        status = int(req.get("status", 0) or 0)
        resp_len = max(0, int(req.get("response_length", 0) or 0))
        content_type = str(req.get("content_type", "") or "").lower()
        has_sql_err = 1.0 if req.get("has_sql_error") else 0.0
        has_stack = 1.0 if req.get("has_stack_trace") else 0.0
        ia_s = max(0.0, float(req.get("inter_arrival_s", 0.0) or 0.0))

        raw_qb = f"{query} {body}"
        dec_query = _double_unquote(query)
        dec_body = _double_unquote(body)
        dec_path = _double_unquote(path)
        dec_blob = f"{dec_path}?{dec_query}\n{dec_body}"

        params = parse_qsl(query, keep_blank_values=True)
        max_val_len = max((len(_double_unquote(v)) for _, v in params), default=0)
        param_vals_dec = [_double_unquote(v).strip() for _, v in params]

        pct_ratio = (raw_qb.count("%") * 3.0) / max(1, len(raw_qb)) if raw_qb.strip() else 0.0
        pct_ratio = min(1.0, pct_ratio)
        eval_text = dec_query + (" " + dec_body if dec_body else "")
        spec_ratio = len(_SPECIAL_RE.findall(eval_text)) / max(1, len(eval_text)) if eval_text.strip() else 0.0
        entropy = _shannon_entropy(eval_text[:512]) / 8.0

        sqli_hits = sum(1 for p in SQLI_DETECT_RE if p.search(dec_blob))
        xss_hits = sum(1 for p in XSS_DETECT_RE if p.search(dec_blob))
        sqli_frac = sqli_hits / len(SQLI_DETECT_RE)
        xss_frac = xss_hits / len(XSS_DETECT_RE)

        tokens = re.findall(r"[A-Za-z_]+", dec_blob)
        sql_kw_density = (len(SQL_KEYWORDS_RE.findall(dec_blob)) / max(1, len(tokens))) if tokens else 0.0
        sql_kw_density = min(1.0, sql_kw_density)

        quote_cnt = len(_QUOTE_RE.findall(eval_text))
        angle_cnt = eval_text.count("<") + eval_text.count(">")
        comment_cnt = len(_COMMENT_OP_RE.findall(eval_text))

        numeric_q = 1.0 if (param_vals_dec and all(_NUMERIC_RE.match(v) for v in param_vals_dec if v != "")) else 0.0
        boundary_v = 1.0 if any(v.lower() in BOUNDARY_TOKENS for v in param_vals_dec) else 0.0
        traversal_hint = 1.0 if ("../" in dec_blob or "..\\" in dec_blob) else 0.0

        lpath = dec_path.lower()
        admin_p = 1.0 if ("/admin" in lpath or "administration" in lpath) else 0.0
        api_p = 1.0 if ("/api/" in lpath or "/rest/" in lpath) else 0.0
        auth_p = 1.0 if any(k in lpath for k in ("/login", "/logout", "/authenticate", "/token")) else 0.0
        search_p = 1.0 if "search" in lpath else 0.0
        recon_p = 1.0 if _RECON_PATH_RE.search(lpath) else 0.0
        is_static = 1.0 if _STATIC_EXT_RE.search(lpath) else 0.0

        log_resp_len = math.log1p(resp_len)

        vec: List[float] = [
            1.0 if method == "GET" else 0.0,
            1.0 if method == "POST" else 0.0,
            1.0 if method in ("PUT", "DELETE", "PATCH") else 0.0,
            is_static,
            float(len([p for p in dec_path.split("/") if p])),
            1.0 if query else 0.0,
            math.log1p(len(dec_query)),
            math.log1p(len(dec_body)),
            float(len(params)),
            math.log1p(max_val_len),
            pct_ratio,
            spec_ratio,
            entropy,
            sqli_frac,
            xss_frac,
            sql_kw_density,
            math.log1p(quote_cnt),
            math.log1p(angle_cnt),
            math.log1p(comment_cnt),
            numeric_q,
            boundary_v,
            traversal_hint,
            admin_p,
            api_p,
            auth_p,
            search_p,
            recon_p,
            1.0 if 200 <= status < 300 else 0.0,
            1.0 if 300 <= status < 400 else 0.0,
            1.0 if 400 <= status < 500 else 0.0,
            1.0 if status >= 500 else 0.0,
            log_resp_len,
            has_sql_err,
            has_stack,
            1.0 if "json" in content_type else 0.0,
            1.0 if "html" in content_type else 0.0,
        ]

        if self.config.include_auth_headers:
            vec.append(1.0 if req.get("has_auth_header") else 0.0)
            vec.append(1.0 if req.get("has_cookie") else 0.0)
        if self.config.include_identity_header:
            vec.append(1.0 if req.get("has_x_user_email") else 0.0)
        if self.config.include_position:
            vec.append(math.log1p(self._step))
        if self.config.include_timing:
            vec.append(math.log1p(ia_s))

        # Snapshot strictly BEFORE incorporating current request into history!
        ptmpl = _normalize_path_template(dec_path)
        prev_len_mean = (self._resp_len_sum / self._resp_len_count) if self._resp_len_count > 0 else log_resp_len
        resp_delta = log_resp_len - prev_len_mean

        if self.config.include_context:
            endp_div = float(len({v for p, v in self._recent_vals if p == ptmpl}))
            path_div = float(len(set(self._recent_paths)))
            err_rate = (sum(self._recent_errors) / len(self._recent_errors)) if self._recent_errors else 0.0
            recon_rate = (sum(self._recent_recon) / len(self._recent_recon)) if self._recent_recon else 0.0
            fuzz_rate = (sum(self._recent_fuzz) / len(self._recent_fuzz)) if self._recent_fuzz else 0.0
            vec.extend([
                resp_delta,
                endp_div,
                path_div,
                err_rate,
                recon_rate,
                fuzz_rate,
                self._attack_pressure,
                self._enum_pressure,
                self._sql_err_pressure,
            ])

        # Update causal state using ONLY request t (never peeks ahead!)
        self._step += 1
        self._recent_paths.append(ptmpl)
        if query:
            self._recent_vals.append((ptmpl, dec_query[:120]))
        self._recent_errors.append(1 if status >= 400 else 0)
        self._recent_recon.append(1 if recon_p > 0 else 0)
        is_fuzz_like = 1 if (boundary_v > 0 or (quote_cnt > 0 and sqli_hits == 0 and xss_hits == 0) or status >= 500) else 0
        self._recent_fuzz.append(is_fuzz_like)
        cur_endp_div = float(len({v for p, v in self._recent_vals if p == ptmpl}))
        self._attack_pressure = DECAY * self._attack_pressure + (1.0 - DECAY) * (1.0 if (sqli_hits > 0 or xss_hits > 0) else 0.0)
        self._enum_pressure = DECAY * self._enum_pressure + (1.0 - DECAY) * min(1.0, cur_endp_div / ENUM_NORM)
        self._sql_err_pressure = DECAY * self._sql_err_pressure + (1.0 - DECAY) * has_sql_err
        self._resp_len_sum += log_resp_len
        self._resp_len_count += 1

        return vec


def extract_session_matrix(session: Dict[str, Any], config: Optional[FeatureConfig] = None) -> List[List[float]]:
    ext = SessionFeatureExtractorV3(config=config)
    return [ext.extract(r) for r in (session.get("requests") or [])]
