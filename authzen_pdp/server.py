"""HTTP server for the AuthZEN 1.0 PDP.

    python -m authzen_pdp --mode agent --port 8080
    python -m authzen_pdp --mode todo --port 8081
    python -m authzen_pdp --mode certification --port 8082

Environment variables (command-line flags win):

* AUTHZEN_MODE: "agent" (default), "todo" or "certification".
* PTC_POLICY: bundled policy name or policy file for agent mode
  (default coding-agent-starter).
* AUTHZEN_API_KEY: if set, requests must send "Authorization: Bearer <key>".
* AUTHZEN_PUBLIC_URL: the PDP identifier for the metadata document, for
  example https://pdp.example.com. Defaults to the request's host.
* PORT: port to listen on (default 8080).

Public demo settings (all optional):

* AUTHZEN_MAX_BODY_BYTES: largest request body accepted, in bytes
  (default 1048576). Bigger bodies get 413.
* AUTHZEN_RATE_LIMIT: requests per client IP per window (default 0, off).
  Past the limit the PDP answers 429 with Retry-After.
* AUTHZEN_RATE_WINDOW: the window in seconds (default 60).
* AUTHZEN_TRUST_PROXY: set to 1 when the PDP runs behind a host proxy such as
  Render or Fly.io, so the client IP is read from Fly-Client-IP or the last
  X-Forwarded-For entry. Leave it off otherwise, since clients can forge
  those headers on a direct connection.
* AUTHZEN_CORS_ORIGINS: comma-separated browser origins allowed to call the
  PDP, or "*" for any. Default is none, which sends no CORS headers.
"""

from __future__ import annotations

import argparse
import hmac
import ipaddress
import json
import math
import os
import sys
import threading
import time
from collections import OrderedDict, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit

from . import protocol
from .agent import AgentPolicy, ToolCallError
from . import todo
from . import certification

MAX_BODY = 1_048_576
MAX_TRACKED_CLIENTS = 10_000
EVALUATION = "/access/v1/evaluation"
EVALUATIONS = "/access/v1/evaluations"
METADATA = "/.well-known/authzen-configuration"
SEARCH = {
    certification.SEARCH_SUBJECT: "subject",
    certification.SEARCH_RESOURCE: "resource",
    certification.SEARCH_ACTION: "action",
}
MODES = ("agent", "todo", "certification")


class Config:
    def __init__(self, mode: str = "agent", policy: str = "coding-agent-starter",
                 api_key: str | None = None, public_url: str | None = None):
        if mode not in MODES:
            raise ValueError(f"mode must be 'agent', 'todo' or 'certification', got {mode!r}")
        self.mode = mode
        self.api_key = api_key or None
        self.public_url = public_url.rstrip("/") if public_url else None
        self.agent = AgentPolicy(policy) if mode == "agent" else None
        self.max_body = MAX_BODY
        self.trust_proxy = False
        self.cors_origins: tuple[str, ...] = ()
        self.limiter: RateLimiter | None = None

    def configure_demo(self, max_body: int = MAX_BODY, rate_limit: int = 0, rate_window: int = 60,
                       trust_proxy: bool = False, cors_origins: tuple[str, ...] = ()) -> "Config":
        if max_body < 1:
            raise ValueError("max body size must be at least 1 byte")
        if rate_limit < 0:
            raise ValueError("rate limit must be 0 (off) or more")
        if rate_window < 1:
            raise ValueError("rate window must be at least 1 second")
        self.max_body = max_body
        self.trust_proxy = trust_proxy
        self.cors_origins = tuple(o.rstrip("/") for o in cors_origins if o)
        self.limiter = RateLimiter(rate_limit, rate_window) if rate_limit else None
        return self

    def decide(self, request: dict[str, Any]) -> dict[str, Any]:
        if self.mode == "certification":
            # Bare decisions, as in todo mode: the conformance suite warns about
            # response members the specification does not define, and a context
            # is never needed here.
            return certification.decide(request)
        if self.mode == "todo":
            # The interop test runner compares batch responses exactly, so todo
            # mode returns bare decisions without a context object.
            return {"decision": todo.decide(request)["decision"]}
        assert self.agent is not None
        return self.agent.decide(request)


class RateLimiter:
    """Sliding-window limit per client IP, kept in memory.

    Each IP keeps the timestamps of its recent requests. Only requests that
    were allowed are recorded, so a client that keeps hammering is let back in
    one window after its last allowed request. The table holds at most
    MAX_TRACKED_CLIENTS IPs; the least recently seen IP is dropped first.
    """

    def __init__(self, limit: int, window: float, max_clients: int = MAX_TRACKED_CLIENTS):
        self.limit = limit
        self.window = float(window)
        self.max_clients = max_clients
        self._hits: OrderedDict[str, deque[float]] = OrderedDict()
        self._lock = threading.Lock()

    def check(self, client: str, now: float | None = None) -> tuple[bool, int]:
        """Return (allowed, retry_after_seconds)."""
        now = time.monotonic() if now is None else now
        cutoff = now - self.window
        with self._lock:
            hits = self._hits.get(client)
            if hits is None:
                hits = deque()
                self._hits[client] = hits
            self._hits.move_to_end(client)
            while hits and hits[0] <= cutoff:
                hits.popleft()
            if len(hits) >= self.limit:
                retry = max(1, math.ceil(hits[0] + self.window - now))
                allowed = False
            else:
                hits.append(now)
                retry = 0
                allowed = True
            while len(self._hits) > self.max_clients:
                self._hits.popitem(last=False)
        return allowed, retry


def _normalize_ip(value: str) -> str | None:
    value = value.strip()
    if value.startswith("["):  # [::1]:443
        value = value[1:].split("]", 1)[0]
    elif value.count(":") == 1:  # 203.0.113.9:443
        value = value.split(":", 1)[0]
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        raise ValueError(f"{name} must be a whole number, got {raw!r}") from None


def _env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in ("1", "true", "yes", "on")


def _reject_constant(name: str) -> Any:
    raise ValueError(f"{name} is not valid JSON")


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate key {key!r}")
        out[key] = value
    return out


def parse_json(raw: bytes) -> Any:
    return json.loads(raw.decode("utf-8"), parse_constant=_reject_constant,
                      object_pairs_hook=_no_duplicates)


class Handler(BaseHTTPRequestHandler):
    server_version = "authzen-pdp"
    sys_version = ""
    protocol_version = "HTTP/1.1"
    # Drop connections that stall, so a slow client can't hold a thread open.
    timeout = 30
    config: Config

    # --- helpers -------------------------------------------------------
    def _send(self, status: int, body: Any, extra: dict[str, str] | None = None) -> None:
        if isinstance(body, str):
            data = body.encode("utf-8")
            ctype = "text/plain; charset=utf-8"
        else:
            data = json.dumps(body).encode("utf-8")
            ctype = "application/json"
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        rid = self.headers.get("X-Request-ID")
        if rid:
            self.send_header("X-Request-ID", rid)
        self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in self._cors_headers().items():
            self.send_header(k, v)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _error(self, status: int, message: str, extra: dict[str, str] | None = None) -> None:
        # The spec describes error bodies as an error message string.
        self._send(status, message, extra)

    def _cors_headers(self) -> dict[str, str]:
        origins = self.config.cors_origins
        origin = self.headers.get("Origin")
        if not origins or not origin:
            return {}
        if "*" in origins:
            return {"Access-Control-Allow-Origin": "*"}
        if origin.rstrip("/").lower() in tuple(o.lower() for o in origins):
            return {"Access-Control-Allow-Origin": origin, "Vary": "Origin"}
        return {"Vary": "Origin"}

    def _client_ip(self) -> str:
        peer = self.client_address[0]
        if not self.config.trust_proxy:
            return peer
        forwarded = self.headers.get("X-Forwarded-For", "")
        if forwarded:
            # The nearest proxy appends the address it saw, so use the last entry.
            last = _normalize_ip(forwarded.split(",")[-1])
            if last:
                return last
        # Fly.io sets Fly-Client-IP. Only trust it on Fly, because elsewhere a
        # client could send that header itself.
        if os.environ.get("FLY_APP_NAME"):
            fly = _normalize_ip(self.headers.get("Fly-Client-IP", ""))
            if fly:
                return fly
        return peer

    def _rate_limited(self) -> bool:
        limiter = self.config.limiter
        if limiter is None or self._path() == "/healthz":
            return False
        allowed, retry = limiter.check(self._client_ip())
        if allowed:
            return False
        self.close_connection = True
        self._error(429, "too many requests", {"Retry-After": str(retry)})
        return True

    def _authorized(self) -> bool:
        key = self.config.api_key
        if not key:
            return True
        header = self.headers.get("Authorization", "")
        scheme, _, token = header.partition(" ")
        return scheme.lower() == "bearer" and hmac.compare_digest(token.strip().encode(), key.encode())

    def _path(self) -> str:
        return urlsplit(self.path).path

    def log_message(self, fmt: str, *args: Any) -> None:
        sys.stderr.write("%s - %s\n" % (self.log_date_time_string(), fmt % args))

    def _close_if_unread_body(self) -> None:
        # GET, HEAD and OPTIONS never read a request body. If the client sent
        # one anyway, the unread bytes would stay in the socket and be parsed
        # as the start of the next request on a keep-alive connection. Close
        # the connection instead, so those bytes are discarded with it.
        if "Transfer-Encoding" in self.headers:
            self.close_connection = True
            return
        lengths = self.headers.get_all("Content-Length") or []
        if not lengths:
            return
        try:
            length = int(lengths[0].strip())
        except ValueError:
            length = -1
        if length != 0 or len(lengths) > 1:
            self.close_connection = True

    # --- routes --------------------------------------------------------
    def do_GET(self) -> None:  # noqa: N802
        self._close_if_unread_body()
        if self._rate_limited():
            return
        path = self._path()
        if path == METADATA or path.startswith(METADATA + "/"):
            base = self.config.public_url
            if base is None:
                host = self.headers.get("Host", "localhost")
                proto = self.headers.get("X-Forwarded-Proto", "http").split(",")[0].strip()
                base = f"{proto}://{host}"
            suffix = path[len(METADATA):]
            doc = {
                "policy_decision_point": base + suffix,
                "access_evaluation_endpoint": base + EVALUATION,
                "access_evaluations_endpoint": base + EVALUATIONS,
            }
            if self.config.mode == "certification":
                doc.update({
                    "search_subject_endpoint": base + certification.SEARCH_SUBJECT,
                    "search_resource_endpoint": base + certification.SEARCH_RESOURCE,
                    "search_action_endpoint": base + certification.SEARCH_ACTION,
                })
            self._send(200, doc)
            return
        if path in ("/healthz", "/"):
            self._send(200, {"status": "ok", "mode": self.config.mode})
            return
        if path in (EVALUATION, EVALUATIONS) or (self.config.mode == "certification" and path in SEARCH):
            self._error(405, "use POST", {"Allow": "POST"})
            return
        self._error(404, "not found")

    def do_HEAD(self) -> None:  # noqa: N802
        self.do_GET()

    def _method_not_allowed(self) -> None:
        self.close_connection = True
        if self._rate_limited():
            return
        allow = "GET, HEAD, POST, OPTIONS" if self.config.cors_origins else "GET, HEAD, POST"
        self._error(405, "method not allowed", {"Allow": allow})

    do_PUT = do_DELETE = do_PATCH = _method_not_allowed  # noqa: N815

    def do_OPTIONS(self) -> None:  # noqa: N802
        # Browser CORS preflight. Answered only when CORS origins are configured.
        self._close_if_unread_body()
        if self._rate_limited():
            return
        if not self.config.cors_origins:
            self.close_connection = True
            self._error(405, "method not allowed", {"Allow": "GET, HEAD, POST"})
            return
        self.send_response(204)
        self.send_header("Content-Length", "0")
        self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in self._cors_headers().items():
            self.send_header(k, v)
        self.send_header("Access-Control-Allow-Methods", "GET, HEAD, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Authorization, Content-Type, X-Request-ID")
        self.send_header("Access-Control-Max-Age", "600")
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()

    def do_POST(self) -> None:  # noqa: N802
        if self._rate_limited():
            return
        path = self._path()
        search_kind = SEARCH.get(path) if self.config.mode == "certification" else None
        if path not in (EVALUATION, EVALUATIONS) and search_kind is None:
            self.close_connection = True
            self._error(404, "not found")
            return
        if not self._authorized():
            self.close_connection = True
            self._error(401, "missing or invalid credentials", {"WWW-Authenticate": 'Bearer realm="authzen"'})
            return

        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        length_header = self.headers.get("Content-Length")
        if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
            self.close_connection = True
            self._error(411, "Content-Length is required")
            return
        try:
            length = int(length_header or "0")
        except ValueError:
            self.close_connection = True
            self._error(400, "invalid Content-Length")
            return
        if length < 0:
            self.close_connection = True
            self._error(400, "invalid Content-Length")
            return
        if length > self.config.max_body:
            self.close_connection = True
            self._error(413, "request body too large")
            return
        raw = self.rfile.read(length) if length > 0 else b""
        if len(raw) < length:
            self.close_connection = True
            self._error(400, "request body ended early")
            return
        if ctype != "application/json":
            self._error(415, "Content-Type must be application/json")
            return
        try:
            body = parse_json(raw)
        except (ValueError, UnicodeDecodeError, RecursionError):
            self._error(400, "request body is not valid JSON")
            return
        if not isinstance(body, dict):
            self._error(400, "request body must be a JSON object")
            return

        try:
            if path == EVALUATION:
                request = protocol.validate_single(body)
                result = self._decide_single(request)
            elif path == EVALUATIONS:
                result = protocol.evaluate_batch(
                    body, self.config.decide, self._item_error,
                    strict_items=self.config.mode == "certification")
            else:
                result = certification.search(search_kind, body)
        except protocol.BadRequest as exc:
            self._error(400, str(exc))
            return
        except Exception as exc:  # never leak a traceback or permit on failure
            self.log_message("internal error: %s", type(exc).__name__)
            self._error(500, "internal error")
            return
        self._send(200, result)

    def _decide_single(self, request: dict[str, Any]) -> dict[str, Any]:
        # Same fail-closed handling as batch items.
        return protocol._safe_decide(self.config.decide, request)

    def _item_error(self, exc: Exception) -> dict[str, Any]:
        return {"decision": False, "context": {"error": {"status": 400, "message": str(exc)}}}


def make_server(config: Config, host: str = "127.0.0.1", port: int = 8080) -> ThreadingHTTPServer:
    handler = type("BoundHandler", (Handler,), {"config": config})
    httpd = ThreadingHTTPServer((host, port), handler)
    httpd.daemon_threads = True
    return httpd


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="authzen_pdp", description="AuthZEN 1.0 PDP backed by predict-then-compile.")
    parser.add_argument("--mode", choices=list(MODES), default=os.environ.get("AUTHZEN_MODE", "agent"))
    parser.add_argument("--policy", default=os.environ.get("PTC_POLICY", "coding-agent-starter"))
    parser.add_argument("--host", default=os.environ.get("HOST", "0.0.0.0"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8080")))
    args = parser.parse_args(argv)
    try:
        config = Config(args.mode, args.policy, os.environ.get("AUTHZEN_API_KEY"),
                        os.environ.get("AUTHZEN_PUBLIC_URL"))
        origins = tuple(o.strip() for o in os.environ.get("AUTHZEN_CORS_ORIGINS", "").split(","))
        config.configure_demo(
            max_body=_env_int("AUTHZEN_MAX_BODY_BYTES", MAX_BODY),
            rate_limit=_env_int("AUTHZEN_RATE_LIMIT", 0),
            rate_window=_env_int("AUTHZEN_RATE_WINDOW", 60),
            trust_proxy=_env_flag("AUTHZEN_TRUST_PROXY"),
            cors_origins=origins,
        )
    except Exception as exc:
        print(f"authzen-pdp: cannot start: {exc}", file=sys.stderr)
        return 2
    httpd = make_server(config, args.host, args.port)
    print(f"authzen-pdp listening on {args.host}:{args.port} (mode {args.mode})", file=sys.stderr)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0
