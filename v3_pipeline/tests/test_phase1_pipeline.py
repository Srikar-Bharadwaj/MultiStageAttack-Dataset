"""Automated unit tests for Phase 1 defensive ingestion, auditing, splits, and Cohen's kappa."""

from __future__ import annotations

import base64
import csv
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from collector.audit_and_split import (
    build_splits,
    cohen_kappa,
    compute_kappa_report,
    export_blinded_audit,
    load_sessions_jsonl,
    run_audit,
)
from collector.ingest_captures import ingest_directory


def _b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def _make_burp_xml(items):
    parts = ['<?xml version="1.0"?><items>']
    for time_str, req_raw, resp_raw, status, rlen in items:
        parts.append(
            f"<item><time>{time_str}</time>"
            f"<url>http://127.0.0.1:9000/</url>"
            f"<status>{status}</status>"
            f"<responselength>{rlen}</responselength>"
            f'<request base64="true">{_b64(req_raw)}</request>'
            f'<response base64="true">{_b64(resp_raw)}</response>'
            f"</item>"
        )
    parts.append("</items>")
    return "".join(parts)


def test_ingest_xml_har_jsonl_dedup_and_scrub(tmp_path):
    raw = tmp_path / "raw_captures"
    out = tmp_path / "data_v3"

    # 1. Burp XML (benign)
    p_burp = raw / "juiceshop" / "burp_manual"
    p_burp.mkdir(parents=True)
    xml_content = _make_burp_xml([
        (
            "Fri Dec 26 10:00:00 IST 2026",
            "GET /rest/products/search?q=apple HTTP/1.1\r\nHost: 127.0.0.1:9000\r\nAuthorization: Bearer secretJWT123\r\nCookie: sid=abc\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"data\":[{\"name\":\"Apple\"}]}",
            200,
            26,
        ),
        (
            "Fri Dec 26 10:00:03 IST 2026",
            "POST /rest/user/login HTTP/1.1\r\nHost: 127.0.0.1:9000\r\nContent-Type: application/json\r\n\r\n{\"email\":\"u@test.local\",\"password\":\"SuperSecret!\"}",
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"authentication\":{\"token\":\"eyJhbGci.abc.def\"}}",
            200,
            45,
        ),
    ])
    (p_burp / "benign_casual__user_auth__js01.xml").write_text(xml_content, encoding="utf-8")
    # Exact duplicate file should be skipped by SHA-256
    (p_burp / "benign_casual__user_auth__js01_copy.xml").write_text(xml_content, encoding="utf-8")

    # 2. HAR (DVWA attack session with dual labelling: static=NORMAL, probe=RECON, fuzz=FUZZING, sqli=INJECTION, dump=EXPLOITATION)
    p_har = raw / "dvwa" / "zap"
    p_har.mkdir(parents=True)
    har = {
        "log": {
            "entries": [
                {
                    "startedDateTime": "2026-12-26T10:05:00.000Z",
                    "time": 12.5,
                    "request": {"method": "GET", "url": "http://127.0.0.1:9001/dvwa/css/main.css", "headers": [{"name": "Host", "value": "127.0.0.1:9001"}]},
                    "response": {"status": 200, "headers": [{"name": "Content-Type", "value": "text/css"}], "content": {"size": 120, "text": "body{}"}},
                },
                {
                    "startedDateTime": "2026-12-26T10:05:02.000Z",
                    "time": 8.0,
                    "request": {"method": "GET", "url": "http://127.0.0.1:9001/admin/phpinfo.php", "headers": [{"name": "Host", "value": "127.0.0.1:9001"}]},
                    "response": {"status": 404, "headers": [{"name": "Content-Type", "value": "text/html"}], "content": {"size": 50, "text": "Not Found"}},
                },
                {
                    "startedDateTime": "2026-12-26T10:05:04.000Z",
                    "time": 9.0,
                    "request": {"method": "GET", "url": "http://127.0.0.1:9001/vulnerabilities/sqli/?id=1'", "headers": [{"name": "Host", "value": "127.0.0.1:9001"}]},
                    "response": {"status": 200, "headers": [{"name": "Content-Type", "value": "text/html"}], "content": {"size": 90, "text": "You have an error in your SQL syntax"}},
                },
                {
                    "startedDateTime": "2026-12-26T10:05:06.000Z",
                    "time": 11.0,
                    "request": {"method": "GET", "url": "http://127.0.0.1:9001/vulnerabilities/sqli/?id=1%27+OR+1%3D1--", "headers": [{"name": "Host", "value": "127.0.0.1:9001"}]},
                    "response": {"status": 200, "headers": [{"name": "Content-Type", "value": "text/html"}], "content": {"size": 90, "text": "You have an error in your SQL syntax"}},
                },
                {
                    "startedDateTime": "2026-12-26T10:05:08.000Z",
                    "time": 15.0,
                    "request": {"method": "GET", "url": "http://127.0.0.1:9001/vulnerabilities/sqli/?id=1%27+UNION+SELECT+user,password+FROM+users--", "headers": [{"name": "Host", "value": "127.0.0.1:9001"}]},
                    "response": {"status": 200, "headers": [{"name": "Content-Type", "value": "text/html"}], "content": {"size": 240, "text": "First name: admin Surname: 5f4dcc3b5aa765d61d8327deb882cf99"}},
                },
            ]
        }
    }
    (p_har / "full_sqli__anon__dvwa01.har").write_text(json.dumps(har), encoding="utf-8")

    # 3. Run ingest
    rep = ingest_directory(str(raw), str(out))
    assert rep["total_sessions"] == 2
    assert rep["total_requests"] == 7
    assert len(rep["skipped_duplicate_files"]) == 1
    assert rep["parse_errors"] == []

    sessions = load_sessions_jsonl(str(out / "all_sessions.jsonl"))
    js_sess = [s for s in sessions if s["app"] == "juiceshop"][0]
    assert js_sess["requests"][0]["headers"]["Authorization"] == "[REDACTED]"
    assert js_sess["requests"][0]["headers"]["Cookie"] == "[REDACTED]"
    assert "SuperSecret!" not in js_sess["requests"][1]["body"]
    assert "[REDACTED]" in js_sess["requests"][1]["body"]
    assert "[JWT_REDACTED]" in js_sess["requests"][1]["resp_preview"]
    assert js_sess["requests"][1]["inter_arrival_s"] == 3.0

    dv_sess = [s for s in sessions if s["app"] == "dvwa"][0]
    assert [r["request_stage"] for r in dv_sess["requests"]] == [0, 1, 2, 3, 4]
    assert dv_sess["requests"][4]["confirmed_exploit"] is True
    assert dv_sess["requests"][2]["has_sql_error"] is True

    # 4. Run audit + splits
    audit = run_audit(sessions)
    assert audit["total_sessions"] == 2
    assert audit["unique_requests"] == 7
    assert audit["global_reuse_ratio"] == 1.0
    assert audit["benign_only_sessions"] == 1
    assert "has_auth_header" in audit["header_shortcut_cramers_v"]

    splits = build_splits(sessions, seed=42)
    assert set(splits["cross_app"].keys()) == {"dvwa", "juiceshop"}
    assert set(splits["leave_one_tool_out"].keys()) == {"burp_manual", "zap"}
    assert splits["cross_app_overlap_audit"]["dvwa"]["test_vs_train_shared_unique_reqs"] == 0

    # 5. Blinded audit CSV hides auto labels + kappa calculation
    blind_csv, key_csv = export_blinded_audit(sessions, str(out), audit_size=7, seed=42)
    with open(blind_csv, "r", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        cols = reader.fieldnames or []
        assert "auto_request_stage" not in cols
        assert "auto_label_basis" not in cols
        rows = list(reader)
    assert len(rows) == 7

    # Simulate two human annotators matching ground truth exactly -> kappa == 1.0
    key_map = {}
    with open(key_csv, "r", encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            key_map[r["audit_id"]] = r["auto_request_stage"]
    for r in rows:
        r["human_label_annotator1"] = key_map[r["audit_id"]]
        r["human_label_annotator2"] = key_map[r["audit_id"]]
    with open(blind_csv, "w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=cols)
        w.writeheader()
        w.writerows(rows)

    krep = compute_kappa_report(blind_csv, key_csv)
    assert krep["annotator1_vs_annotator2"]["cohen_kappa"] == 1.0
    assert krep["auto_rubric_vs_annotator1"]["cohen_kappa"] == 1.0


def test_cohen_kappa_partial_agreement():
    y1 = [0, 0, 1, 1, 2, 2, 3, 3, 4, 4]
    y2 = [0, 0, 1, 2, 2, 2, 3, 3, 4, 4]
    ku = cohen_kappa(y1, y2, weighted=False)
    kw = cohen_kappa(y1, y2, weighted=True)
    assert 0.85 < ku < 0.90
    assert kw > ku


def test_rubric_regression_no_x_user_email_or_json_false_labels():
    """Regression test for real defects caught by the blinded n=300 human audit."""
    from collector.recording_proxy import classify_proxied_request

    # 1) Session-echoed X-User-Email with SQLi payload on routine GET must NOT be INJECTION!
    st, _, _, _, _ = classify_proxied_request(
        "GET", "/rest/basket/7", "", "",
        {"X-User-Email": "admin@juice-sh.op'--"},
        401, "", {}, "application/json", tool_tag="burp_sqlrequests",
    )
    assert st == 0, f"Expected NORMAL (0), got {st}"

    # 2) Valid JSON commerce POST must NOT be FUZZING!
    st2, _, _, _, _ = classify_proxied_request(
        "POST", "/api/BasketItems/", "", '{"ProductId":41,"BasketId":"7","quantity":1}',
        {}, 200, '{"status":"success"}', {}, "application/json", tool_tag="burp_sqlrequests",
    )
    assert st2 == 0, f"Expected NORMAL (0), got {st2}"

    # 3) URL-encoded JS Date cache-buster (?d=Thu%20Sep%2003%202026) must NOT trigger digit regex!
    st3, _, _, _, _ = classify_proxied_request(
        "GET", "/api/Products/6", "d=Thu%20Sep%2003%202026", "",
        {}, 304, "", {}, "", tool_tag="burp_sqlrequests",
    )
    assert st3 == 0, f"Expected NORMAL (0), got {st3}"

    # 4) Genuine command/escape fuzz tokens MUST still be FUZZING!
    for q in ("filename=%24(whoami).jpg", "q=%5C", "q=null"):
        stf, _, _, _, _ = classify_proxied_request(
            "GET", "/rest/products/search", q, "",
            {}, 200, "[]", {}, "application/json", tool_tag="burp_sqlrequests",
        )
        assert stf == 2, f"Expected FUZZING (2) for {q}, got {stf}"
