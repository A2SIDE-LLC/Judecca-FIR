#!/usr/bin/env python3
"""
judecca_discord_2fa_bot.py — JUDECCA v1.4.2 Self-Hosted Discord 2FA Approval Bridge.

Pure Python 3 standard library (zero third-party/pip dependencies).

Protocol:
  POST /request  (Content-Type: application/json)  {"project": "...", "host": "..."}
      -> 200 {"id": "<req_id>", "status": "pending"}
      -> 429 {"error": "too many pending requests"}
  GET  /poll?id=<req_id>
      -> 202 {"status": "pending"}
      -> 200 {"status": "approved", "share": "<64-hex>"}   (single-use; deleted immediately)
      -> 403 {"status": "denied"}                          (single-use; deleted immediately)
      -> 404 {"status": "not_found"}
  POST /approve?id=<req_id>  (Authorization: Bearer <tok>, Content-Type: application/json)
      -> 200 {"id": "<req_id>", "status": "approved"}
  POST /deny?id=<req_id>     (Authorization: Bearer <tok>, Content-Type: application/json)
      -> 200 {"id": "<req_id>", "status": "denied"}
  GET  /health               -> 200 {"status": "ok"}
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
MAX_BODY_BYTES = 65536
MIN_TTL_SEC = 5
MAX_TTL_SEC = 86400
REQ_ID_RE = re.compile(r"^[0-9a-f]{24}$")
DISCORD_WEBHOOK_HOSTS = frozenset({
    "discord.com",
    "discordapp.com",
    "ptb.discord.com",
    "canary.discord.com",
})


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url, code, "HTTP redirects are disabled for webhook delivery", headers, fp
        )


_WEBHOOK_OPENER = urllib.request.build_opener(_NoRedirectHandler())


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


def build_allowed_hosts(bind_host: str, port: int) -> frozenset[str]:
    h = bind_host.strip().lower()
    if h.startswith("[") and h.endswith("]"):
        h_core = h[1:-1]
    else:
        h_core = h
    bind_authority = f"[{h_core}]:{port}" if ":" in h_core else f"{h_core}:{port}"
    return frozenset({
        f"127.0.0.1:{port}",
        f"localhost:{port}",
        f"[::1]:{port}",
        bind_authority,
    })


def validate_share_hex(s: str) -> str:
    s = s.strip().lower()
    if len(s) != 64:
        raise ValueError(f"--share-hex must be exactly 64 hex characters (got {len(s)})")
    try:
        bytes.fromhex(s)
    except ValueError as exc:
        raise ValueError("--share-hex must contain only hexadecimal characters") from exc
    return s


def validate_webhook_url(url: str, allow_custom_https: bool = False) -> str:
    u = url.strip()
    if not u or any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in u):
        raise ValueError("Invalid --webhook-url (empty or contains whitespace/control characters)")
    parsed = urlparse(u)
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        raise ValueError("--webhook-url must use https:// with a valid hostname")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("--webhook-url must not include userinfo credentials")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Invalid port in --webhook-url") from exc
    host = parsed.hostname.lower()
    path_segments = parsed.path.split("/")
    if ".." in path_segments:
        raise ValueError("--webhook-url path must not contain '..'")
    if not allow_custom_https:
        if host not in DISCORD_WEBHOOK_HOSTS or port not in (None, 443):
            raise ValueError(
                "--webhook-url must target an official Discord domain over https:// "
                "(pass --allow-custom-https-webhook to override)"
            )
        if not parsed.path.startswith("/api/webhooks/") or len(parsed.path) <= len("/api/webhooks/"):
            raise ValueError(
                "--webhook-url path must start with /api/webhooks/ "
                "(pass --allow-custom-https-webhook to override)"
            )
    return u


def clamp_ttl(ttl: int) -> int:
    if ttl < MIN_TTL_SEC:
        return MIN_TTL_SEC
    if ttl > MAX_TTL_SEC:
        return MAX_TTL_SEC
    return ttl


class BridgeState:
    def __init__(
        self,
        share_hex: str,
        admin_token: str,
        webhook_url: str | None,
        ttl_sec: int,
        allowed_hosts: frozenset[str] | None = None,
    ) -> None:
        self.share_hex = share_hex
        self.admin_token = admin_token
        self.admin_token_bytes = admin_token.encode("utf-8")
        self.webhook_url = webhook_url
        self.ttl_sec = clamp_ttl(ttl_sec)
        self.allowed_hosts = allowed_hosts or frozenset()
        self._lock = threading.Lock()
        self._requests: dict[str, dict] = {}
        self._webhook_sem = threading.BoundedSemaphore(16)
        self._webhook_pool = ThreadPoolExecutor(max_workers=4)

    def shutdown(self) -> None:
        self._webhook_pool.shutdown(wait=False, cancel_futures=True)

    def _run_webhook_task(self, req_id: str, project: str, host: str) -> None:
        try:
            if self.webhook_url:
                send_discord_webhook(self.webhook_url, req_id, project, host)
        finally:
            self._webhook_sem.release()

    def submit_webhook(self, req_id: str, project: str, host: str) -> None:
        if not self.webhook_url:
            return
        if not self._webhook_sem.acquire(blocking=False):
            print("[JUDECCA 2FA] Warning: webhook queue full (16 in-flight); dropping alert", file=sys.stderr, flush=True)
            return
        try:
            self._webhook_pool.submit(self._run_webhook_task, req_id, project, host)
        except RuntimeError:
            self._webhook_sem.release()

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
            f"Approve via `POST /approve?id={req_id}` or deny via `POST /deny?id={req_id}` "
            f"(with `Authorization: Bearer <admin_token>`)."
        ),
        "allowed_mentions": {"parse": []},
    }
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        webhook_url,
        data=data,
        headers={
            "Content-Type": "application/json",
            "User-Agent": "Judecca-2FA-Bridge/1.4.2",
        },
        method="POST",
    )
    try:
        with _WEBHOOK_OPENER.open(req, timeout=5) as resp:
            resp.read(65536)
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
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def _validate_request_security(self, is_post: bool) -> bool:
            # 1. Strict Host allowlist; reject missing or duplicate Host with 403
            hosts = self.headers.get_all("Host") or []
            if len(hosts) != 1:
                self._send_json(403, {"error": "forbidden_host"})
                return False
            host_val = hosts[0].strip().lower()
            if not host_val or (state.allowed_hosts and host_val not in state.allowed_hosts):
                self._send_json(403, {"error": "forbidden_host"})
                return False

            # 2. Strict Origin check; reject cross-origin or duplicate Origin with 403
            origins = self.headers.get_all("Origin") or []
            if len(origins) > 1:
                self._send_json(403, {"error": "forbidden_origin"})
                return False
            if len(origins) == 1:
                origin_val = origins[0].strip().lower()
                if origin_val:
                    if not origin_val.startswith("http://"):
                        self._send_json(403, {"error": "forbidden_origin"})
                        return False
                    origin_host = origin_val[7:]
                    if state.allowed_hosts and origin_host not in state.allowed_hosts:
                        self._send_json(403, {"error": "forbidden_origin"})
                        return False

            # 3. Strict Sec-Fetch-Site check; reject anything outside ("", "same-origin", "none") with 403
            sfs_list = self.headers.get_all("Sec-Fetch-Site") or []
            if len(sfs_list) > 1:
                self._send_json(403, {"error": "forbidden_fetch_site"})
                return False
            sfs_val = sfs_list[0].strip().lower() if sfs_list else ""
            if sfs_val not in ("", "same-origin", "none"):
                self._send_json(403, {"error": "forbidden_fetch_site"})
                return False

            # 4. Reject Transfer-Encoding (request smuggling / unbounded chunked streams)
            if self.headers.get_all("Transfer-Encoding"):
                self._send_json(400, {"error": "transfer_encoding_not_supported"})
                return False

            # 5. Reject duplicate or invalid Content-Length
            cl_list = self.headers.get_all("Content-Length") or []
            if len(cl_list) > 1:
                self._send_json(400, {"error": "duplicate_content_length"})
                return False
            if cl_list:
                cl_raw = cl_list[0].strip()
                if not cl_raw or not cl_raw.isascii() or not cl_raw.isdigit():
                    self._send_json(400, {"error": "invalid_content_length"})
                    return False
                cl_val = int(cl_raw)
                if not is_post and cl_val > 0:
                    self._send_json(400, {"error": "unexpected_body"})
                    return False
                if cl_val > MAX_BODY_BYTES:
                    self._send_json(413, {"error": "payload_too_large"})
                    return False

            # 6. Require Content-Type: application/json on all POST requests (415)
            if is_post:
                ct_list = self.headers.get_all("Content-Type") or []
                if len(ct_list) != 1:
                    self._send_json(415, {"error": "content_type_must_be_json"})
                    return False
                media_type = ct_list[0].split(";", 1)[0].strip().lower()
                if media_type != "application/json":
                    self._send_json(415, {"error": "content_type_must_be_json"})
                    return False

            return True

        def _read_json_body(self) -> dict | None:
            cl_raw = (self.headers.get("Content-Length") or "0").strip()
            if not cl_raw.isascii() or not cl_raw.isdigit():
                return None
            length = int(cl_raw)
            if length < 0 or length > MAX_BODY_BYTES:
                return None
            if length == 0:
                return {}
            raw = self.rfile.read(length)
            if len(raw) != length:
                return None
            try:
                parsed = json.loads(raw.decode("utf-8"))
                return parsed if isinstance(parsed, dict) else None
            except (UnicodeDecodeError, json.JSONDecodeError):
                return None

        def _check_admin_token(self) -> bool:
            auth_list = self.headers.get_all("Authorization") or []
            if len(auth_list) != 1:
                return False
            auth = auth_list[0].strip()
            if len(auth) <= 7 or auth[:7].lower() != "bearer ":
                return False
            tok = auth[7:].strip()
            if not tok:
                return False
            return secrets.compare_digest(tok.encode("utf-8"), state.admin_token_bytes)

        def do_GET(self) -> None:
            if not self._validate_request_security(is_post=False):
                return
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
            if not self._validate_request_security(is_post=True):
                return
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
                    f"— approve via POST /approve?id={req_id} (Authorization: Bearer <admin_token>)",
                    flush=True,
                )
                state.submit_webhook(req_id, project, host)

                self._send_json(200, {"id": req_id, "status": "pending"})
                return

            if parsed.path in ("/approve", "/deny"):
                # Reject query-string ?token= explicitly / authenticate strictly via Authorization: Bearer
                if "token" in qs or not self._check_admin_token():
                    self._send_json(401, {"error": "unauthorized"})
                    return
                body = self._read_json_body()
                if body is None:
                    self._send_json(400, {"error": "invalid json"})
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
    parser = argparse.ArgumentParser(description="JUDECCA v1.4.2 Discord 2FA Approval Bridge")
    parser.add_argument("--bind", default="127.0.0.1:19455", help="Bind address host:port (default: 127.0.0.1:19455)")
    parser.add_argument(
        "--share-hex",
        default=None,
        help="64-hex 2-of-2 share released upon approval (or JUDECCA_2FA_SHARE_HEX env var)",
    )
    parser.add_argument("--webhook-url", default=None, help="Optional Discord Webhook URL for build approval alerts")
    parser.add_argument(
        "--allow-custom-https-webhook",
        action="store_true",
        help="Allow non-Discord https:// webhook endpoints",
    )
    parser.add_argument(
        "--admin-token",
        default=None,
        help="Admin approval token (or JUDECCA_2FA_ADMIN_TOKEN env var; auto-generated if omitted)",
    )
    parser.add_argument("--ttl", type=int, default=300, help="Pending request TTL in seconds (clamped to 5..86400, default: 300)")
    args = parser.parse_args()

    raw_share = args.share_hex if args.share_hex is not None else os.environ.get("JUDECCA_2FA_SHARE_HEX", "")
    if not raw_share:
        print("[JUDECCA 2FA] Error: --share-hex or JUDECCA_2FA_SHARE_HEX is required", file=sys.stderr)
        return 2

    try:
        host, port = parse_bind(args.bind)
        share_hex = validate_share_hex(raw_share)
        webhook_url = (
            validate_webhook_url(args.webhook_url, allow_custom_https=args.allow_custom_https_webhook)
            if args.webhook_url
            else None
        )
    except ValueError as exc:
        print(f"[JUDECCA 2FA] Error: {exc}", file=sys.stderr)
        return 2

    ttl_sec = clamp_ttl(args.ttl)
    allowed_hosts = build_allowed_hosts(host, port)
    env_admin = os.environ.get("JUDECCA_2FA_ADMIN_TOKEN")
    admin_token = args.admin_token if args.admin_token else (env_admin if env_admin else secrets.token_urlsafe(24))
    state = BridgeState(
        share_hex=share_hex,
        admin_token=admin_token,
        webhook_url=webhook_url,
        ttl_sec=ttl_sec,
        allowed_hosts=allowed_hosts,
    )
    server = ReusableThreadingHTTPServer((host, port), make_handler(state))

    print(f"[JUDECCA 2FA] Bridge listening on http://{host}:{port}", flush=True)
    print(f"[JUDECCA 2FA] Admin token: {admin_token}", flush=True)
    if webhook_url:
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
