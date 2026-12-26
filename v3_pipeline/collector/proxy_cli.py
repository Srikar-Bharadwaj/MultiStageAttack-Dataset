"""
Command-line launcher for the local loopback-only recording proxy.

Usage example (Windows PowerShell 5.1 — single line or backtick ` continuation):

    python -m collector.proxy_cli --app juiceshop --tool burp_manual --archetype benign_casual --auth anon --operator op1 --port 8888

Records strictly loopback targets (127.0.0.1 / localhost on ports 9000, 9001, 9002).
Flushes the JSONL session record and .meta.json sidecar live whenever new requests
arrive (and once more cleanly on Ctrl+C) so captured data is never lost if a
terminal closes unexpectedly.
"""

from __future__ import annotations

import argparse
import json
import os
import time
from datetime import datetime, timezone

from .recording_proxy import start_recording_proxy
from .schema import SessionRecord


def main() -> None:
    parser = argparse.ArgumentParser(description="Loopback-only HTTP session recording proxy")
    parser.add_argument("--app", required=True, help="Target app name, e.g. juiceshop, dvwa, webgoat")
    parser.add_argument("--tool", required=True, help="Tool profile id, e.g. burp_manual, zap, sqlmap, playwright, client_a")
    parser.add_argument("--archetype", required=True, help="Session archetype, e.g. benign_casual, benign_hard, benign_admin, recon_only, recon_fuzz, full_sqli, full_xss, opportunistic, sqlmap_campaign")
    parser.add_argument("--auth", required=True, choices=["anon", "user_auth", "admin_auth", "mixed_auth_transition"], help="Authentication state for this session")
    parser.add_argument("--payload-lib", default="unspecified", help="Payload/wordlist library id (e.g. A, B, sqlmap, browser, benign)")
    parser.add_argument("--operator", default="op1", help="Operator/annotator id")
    parser.add_argument("--security-level", default="default", help="Target app security level (e.g. default, low, medium)")
    parser.add_argument("--pacing", default="native", help="Pacing mode (e.g. manual, browser_paced, fast_auto, moderate_auto, sqlmap_native)")
    parser.add_argument("--session-id", default="", help="Optional custom session id")
    parser.add_argument("--out-dir", default="raw_captures", help="Base output directory for captured sessions")
    parser.add_argument("--port", type=int, default=8888, help="Localhost port for the proxy (default: 8888)")
    parser.add_argument("--notes", default="", help="Optional free-text notes stored in .meta.json")
    args = parser.parse_args()

    ts_slug = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    sid = args.session_id.strip() or f"{args.app}_{args.tool}_{args.archetype}_{args.auth}_{ts_slug}"
    target_dir = os.path.join(args.out_dir, args.app, args.tool)
    os.makedirs(target_dir, exist_ok=True)
    stem = f"{args.archetype}__{args.auth}__{sid}"
    out_jsonl = os.path.join(target_dir, f"{stem}.jsonl")
    out_meta = os.path.join(target_dir, f"{stem}.meta.json")

    server, state = start_recording_proxy(port=args.port, tool_tag=args.tool, archetype=args.archetype)
    print(f"[recording_proxy] Listening on http://127.0.0.1:{args.port} (loopback targets 9000/9001/9002 only)")
    print(f"[recording_proxy] Session ID: {sid}")
    print(f"[recording_proxy] Output:     {out_jsonl}")
    print("[recording_proxy] Press Ctrl+C when finished to save session.")

    def _write_snapshot(records_list):
        if not records_list:
            return
        session = SessionRecord(
            session_id=sid,
            app=args.app.lower(),
            tool_profile=args.tool.lower(),
            payload_library=args.payload_lib,
            archetype=args.archetype.lower(),
            auth_state=args.auth.lower(),
            security_level=args.security_level.lower(),
            pacing_mode=args.pacing.lower(),
            requests=records_list,
        )
        tmp_jsonl = out_jsonl + ".tmp"
        with open(tmp_jsonl, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(session.to_dict(), ensure_ascii=False) + "\n")
        os.replace(tmp_jsonl, out_jsonl)

        meta = {
            "session_id": sid,
            "app": session.app,
            "tool_profile": session.tool_profile,
            "payload_library": session.payload_library,
            "archetype": session.archetype,
            "auth_state": session.auth_state,
            "security_level": session.security_level,
            "pacing_mode": session.pacing_mode,
            "operator_id": args.operator,
            "notes": args.notes,
            "recorded_at_utc": ts_slug,
            "num_requests": len(records_list),
        }
        tmp_meta = out_meta + ".tmp"
        with open(tmp_meta, "w", encoding="utf-8") as fh:
            json.dump(meta, fh, indent=2)
        os.replace(tmp_meta, out_meta)

    last_count = 0
    try:
        while True:
            time.sleep(1.0)
            with state.lock:
                snapshot = list(state.records)
            if len(snapshot) != last_count:
                _write_snapshot(snapshot)
                print(f"  recorded & flushed {len(snapshot)} HTTP transactions...", flush=True)
                last_count = len(snapshot)
    except KeyboardInterrupt:
        print("\n[recording_proxy] Stopping and saving session...")
    finally:
        server.shutdown()
        server.server_close()

    records = state.drain()
    if not records:
        print("[recording_proxy] No requests recorded; nothing written.")
        return

    _write_snapshot(records)
    print(f"[recording_proxy] Saved {len(records)} transactions -> {out_jsonl}")
    print(f"[recording_proxy] Saved metadata sidecar -> {out_meta}")


if __name__ == "__main__":
    main()
