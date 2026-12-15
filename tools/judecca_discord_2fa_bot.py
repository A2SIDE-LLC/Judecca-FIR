#!/usr/bin/env python3
"""
judecca_discord_2fa_bot.py — JUDECCA v1.3.1 Self-Hosted Discord 2FA Approval Bridge.

Pure Python 3 standard library (zero third-party/pip dependencies).

Protocol:
  POST /request                          {"project": "...", "host": "..."}
      -> 200 {"id": "<req_id>", "status": "pending"}
      -> 429 {"error": "too many pending requests"}
  GET  /poll?id=<req_id>
      -> 202 {"status": "pending"}
      -> 200 {"status": "approved", "share": "<64-hex>"}   (single-use; deleted immediately)
      -> 403 {"status": "denied"}                          (single-use; deleted immediately)
      -> 404 {"status": "not_found"}
  POST /approve?id=<req_id>&token=<tok>  -> 200 {"id": "<req_id>", "status": "approved"}
  POST /deny?id=<req_id>&token=<tok>     -> 200 {"id": "<req_id>", "status": "denied"}
  GET  /health                           -> 200 {"status": "ok"}
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re
import secrets
import sys
import threading
import time
from urllib.parse import parse_qs, urlparse
import urllib.error
import urllib.request

MAX_PENDING = 64
REQ_ID_RE = re.compile(r"^[0-9a-f]{24}$")


def sanitize_field(val: object, max_len: int = 128) -> str:
    s = str(val)
    cleaned = "".join(ch for ch in s if ord(ch) >= 0x20 and ord(ch) != 0x7F and ch != "`")
    return cleaned[:max_len] or "unknown"


def parse_bind(bind_str: str) -> tuple[str, int]:
    if bind_str.startswith("["):
        rb = bind_str.find("]")
        if rb == -1 or rb + 1 >= len(bind_str) or bind_str[rb + 1] != ":":
            raise ValueError(f"Invalid --bind address: {bind_str}")
        host = bind_str[1:rb]
        port = int(bind_str[rb + 2 :])
    else:
        if ":" not in bind_str:
            raise ValueError(f"Invalid --bind address (expected host:port): {bind_str}")
        host, port_str = bind_str.rsplit(":", 1)
        port = int(port_str)
    if not (1 <= port <= 65535):
        raise ValueError(f"Port out of range: {port}")
    return host, port


def validate_share_hex(s: str) -> str:
    s = s.strip().lower()
    if len(s) != 64:
        raise ValueError(f"--share-hex must be exactly 64 hex characters (got {len(s)})")
    try:
        bytes.fromhex(s)
    except ValueError as exc:
        raise ValueError("--share-hex must contain only hexadecimal characters") from exc
    return s


class BridgeState:
    def __init__(self, share_hex: str, admin_token: str, webhook_url: str | None, ttl_sec: int) -> None:
        self.share_hex = share_hex
        self.admin_token = admin_token
        self.webhook_url = webhook_url
        self.ttl_sec = ttl_sec
        self._lock = threading.Lock()
        self._requests: dict[str, dict] = {}
        self._webhook_pool = ThreadPoolExecutor(max_workers=4)

    def shutdown(self) -> None:
        self._webhook_pool.shutdown(wait=False, cancel_futures=True)

    def submit_webhook(self, req_id: str, project: str, host: str) -> None:
        if self.webhook_url:
            self._webhook_pool.submit(send_discord_webhook, self.webhook_url, req_id, project, host)

    def _prune_locked(self, now: float) -> None:
        expired = [rid for rid, rec in self._requests.items() if now - rec["created"] > self.ttl_sec]
        for rid in expired:
            del self._requests[rid]

    def create_request(self, project: str, host: str) -> str | None:
        req_id = secrets.token_hex(12)
        now = time.time()
        with self._lock:
            self._prune_locked(now)
            if len(self._requests) >= MAX_PENDING:
                return None
            self._requests[req_id] = {
                "project": project,
                "host": host,
                "status": "pending",
                "created": now,
            }
        return req_id

    def set_decision(self, req_id: str, status: str) -> bool:
        now = time.time()
        with self._lock:
            self._prune_locked(now)
            rec = self._requests.get(req_id)
            if rec is None or rec["status"] != "pending":
                return False
            rec["status"] = status
            return True

    def poll(self, req_id: str) -> tuple[int, dict]:
        now = time.time()
        with self._lock:
            self._prune_locked(now)
            rec = self._requests.get(req_id)
            if rec is None:
                return 404, {"status": "not_found"}
            st = rec["status"]
            if st == "pending":
                return 202, {"status": "pending"}
            if st == "approved":
                del self._requests[req_id]
                return 200, {"status": "approved", "share": self.share_hex}
            if st == "denied":
                del self._requests[req_id]
                return 403, {"status": "denied"}
            del self._requests[req_id]
            return 403, {"status": "denied"}


def send_discord_webhook(webhook_url: str, req_id: str, project: str, host: str) -> None:
    payload = {
        "content": (
            f"**[JUDECCA 2FA]** Build approval requested\n"
            f"- Request ID: `{req_id}`\n"
            f"- Project: `{project}`\n"
            f"- Host: `{host}`\n"
            f"Approve via `POST /approve?id={req_id}&token=<admin_token>` "
            f"or deny via `POST /deny?id={req_id}&token=<admin_token>`."
        ),
        "allowed_mentions": {"parse": []},
    }
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        webhook_url,
        data=data,
        headers={
            "Content-Type": "application/json",
            "User-Agent": "Judecca-2FA-Bridge/1.3.1",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            resp.read()
    except (urllib.error.URLError, OSError) as exc:
        print(f"[JUDECCA 2FA] Warning: Discord webhook delivery failed: {exc}", file=sys.stderr, flush=True)


def make_handler(state: BridgeState):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def setup(self) -> None:
            super().setup()
            self.request.settimeout(5.0)

        def log_message(self, format: str, *args) -> None:
            # Keep stdout clean for structured [JUDECCA 2FA] lines; log errors only.
            pass

        def _send_json(self, code: int, obj: dict) -> None:
            body = json.dumps(obj, separators=(",", ":")).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def _read_json_body(self) -> dict | None:
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                return None
            if length < 0 or length > 65536:
                return None
            if length == 0:
                return {}
            raw = self.rfile.read(length)
            try:
                parsed = json.loads(raw.decode("utf-8"))
                return parsed if isinstance(parsed, dict) else None
            except (UnicodeDecodeError, json.JSONDecodeError):
                return None

        def _check_admin_token(self, qs: dict[str, list[str]], body: dict | None) -> bool:
            tok = qs.get("token", [""])[0]
            if not tok:
                auth = self.headers.get("Authorization", "")
                if auth.startswith("Bearer "):
                    tok = auth[7:].strip()
            if not tok and isinstance(body, dict) and isinstance(body.get("token"), str):
                tok = body["token"]
            return bool(tok) and secrets.compare_digest(tok, state.admin_token)

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            if parsed.path == "/health":
                self._send_json(200, {"status": "ok"})
                return
            if parsed.path == "/poll":
                qs = parse_qs(parsed.query)
                req_id = qs.get("id", [""])[0]
                if not req_id or not REQ_ID_RE.match(req_id):
                    self._send_json(400, {"error": "invalid id"})
                    return
                code, payload = state.poll(req_id)
                self._send_json(code, payload)
                return
            self._send_json(404, {"error": "not found"})

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            qs = parse_qs(parsed.query)

            if parsed.path == "/request":
                body = self._read_json_body()
                if body is None:
                    self._send_json(400, {"error": "invalid json"})
                    return
                project = sanitize_field(body.get("project", "unknown"))
                host = sanitize_field(body.get("host", "unknown"))
                req_id = state.create_request(project, host)
                if req_id is None:
                    self._send_json(429, {"error": "too many pending requests"})
                    return

                print(
                    f"[JUDECCA 2FA] Build request {req_id} from {host} for {project} "
                    f"— approve via POST /approve?id={req_id}&token=<admin_token>",
                    flush=True,
                )
                state.submit_webhook(req_id, project, host)

                self._send_json(200, {"id": req_id, "status": "pending"})
                return

            if parsed.path in ("/approve", "/deny"):
                body = self._read_json_body()
                if not self._check_admin_token(qs, body):
                    self._send_json(401, {"error": "unauthorized"})
                    return
                req_id = qs.get("id", [""])[0]
                if not req_id and isinstance(body, dict) and isinstance(body.get("id"), str):
                    req_id = body["id"]
                if not req_id or not REQ_ID_RE.match(req_id):
                    self._send_json(400, {"error": "invalid id"})
                    return
                decision = "approved" if parsed.path == "/approve" else "denied"
                if not state.set_decision(req_id, decision):
                    self._send_json(404, {"error": "request not found or already decided"})
                    return
                print(f"[JUDECCA 2FA] Request {req_id} -> {decision}", flush=True)
                self._send_json(200, {"id": req_id, "status": decision})
                return

            self._send_json(404, {"error": "not found"})

    return Handler


class ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def main() -> int:
    parser = argparse.ArgumentParser(description="JUDECCA v1.3.1 Discord 2FA Approval Bridge")
    parser.add_argument("--bind", default="127.0.0.1:19455", help="Bind address host:port (default: 127.0.0.1:19455)")
    parser.add_argument(
        "--share-hex",
        default=None,
        help="64-hex 2-of-2 share released upon approval (or JUDECCA_2FA_SHARE_HEX env var)",
    )
    parser.add_argument("--webhook-url", default=None, help="Optional Discord Webhook URL for build approval alerts")
    parser.add_argument(
        "--admin-token",
        default=None,
        help="Admin approval token (or JUDECCA_2FA_ADMIN_TOKEN env var; auto-generated if omitted)",
    )
    parser.add_argument("--ttl", type=int, default=300, help="Pending request TTL in seconds (default: 300)")
    args = parser.parse_args()

    raw_share = args.share_hex if args.share_hex is not None else os.environ.get("JUDECCA_2FA_SHARE_HEX", "")
    if not raw_share:
        print("[JUDECCA 2FA] Error: --share-hex or JUDECCA_2FA_SHARE_HEX is required", file=sys.stderr)
        return 2

    try:
        host, port = parse_bind(args.bind)
        share_hex = validate_share_hex(raw_share)
    except ValueError as exc:
        print(f"[JUDECCA 2FA] Error: {exc}", file=sys.stderr)
        return 2

    env_admin = os.environ.get("JUDECCA_2FA_ADMIN_TOKEN")
    admin_token = args.admin_token if args.admin_token else (env_admin if env_admin else secrets.token_urlsafe(24))
    state = BridgeState(share_hex=share_hex, admin_token=admin_token, webhook_url=args.webhook_url, ttl_sec=args.ttl)
    server = ReusableThreadingHTTPServer((host, port), make_handler(state))

    print(f"[JUDECCA 2FA] Bridge listening on http://{host}:{port}", flush=True)
    print(f"[JUDECCA 2FA] Admin token: {admin_token}", flush=True)
    if args.webhook_url:
        print("[JUDECCA 2FA] Discord webhook: configured", flush=True)

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[JUDECCA 2FA] Shutting down.", flush=True)
    finally:
        server.server_close()
        state.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
