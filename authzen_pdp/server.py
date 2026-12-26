"""HTTP server for the AuthZEN 1.0 PDP.

    python -m authzen_pdp --mode agent --port 8080
    python -m authzen_pdp --mode todo --port 8081

Environment variables (command-line flags win):

* AUTHZEN_MODE: "agent" (default) or "todo".
* PTC_POLICY: bundled policy name or policy file for agent mode
  (default coding-agent-starter).
* AUTHZEN_API_KEY: if set, requests must send "Authorization: Bearer <key>".
* AUTHZEN_PUBLIC_URL: the PDP identifier for the metadata document, for
  example https://pdp.example.com. Defaults to the request's host.
* PORT: port to listen on (default 8080).
"""

from __future__ import annotations

import argparse
import hmac
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit

from . import protocol
from .agent import AgentPolicy, ToolCallError
from . import todo

MAX_BODY = 1_048_576
EVALUATION = "/access/v1/evaluation"
EVALUATIONS = "/access/v1/evaluations"
METADATA = "/.well-known/authzen-configuration"


class Config:
    def __init__(self, mode: str = "agent", policy: str = "coding-agent-starter",
                 api_key: str | None = None, public_url: str | None = None):
        if mode not in ("agent", "todo"):
            raise ValueError(f"mode must be 'agent' or 'todo', got {mode!r}")
        self.mode = mode
        self.api_key = api_key or None
        self.public_url = public_url.rstrip("/") if public_url else None
        self.agent = AgentPolicy(policy) if mode == "agent" else None

    def decide(self, request: dict[str, Any]) -> dict[str, Any]:
        if self.mode == "todo":
            # The interop test runner compares batch responses exactly, so todo
            # mode returns bare decisions without a context object.
            return {"decision": todo.decide(request)["decision"]}
        assert self.agent is not None
        return self.agent.decide(request)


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

    # --- routes --------------------------------------------------------
    def do_GET(self) -> None:  # noqa: N802
        path = self._path()
        if path == METADATA or path.startswith(METADATA + "/"):
            base = self.config.public_url
            if base is None:
                host = self.headers.get("Host", "localhost")
                proto = self.headers.get("X-Forwarded-Proto", "http").split(",")[0].strip()
                base = f"{proto}://{host}"
            suffix = path[len(METADATA):]
            self._send(200, {
                "policy_decision_point": base + suffix,
                "access_evaluation_endpoint": base + EVALUATION,
                "access_evaluations_endpoint": base + EVALUATIONS,
            })
            return
        if path in ("/healthz", "/"):
            self._send(200, {"status": "ok", "mode": self.config.mode})
            return
        if path in (EVALUATION, EVALUATIONS):
            self._error(405, "use POST", {"Allow": "POST"})
            return
        self._error(404, "not found")

    def do_HEAD(self) -> None:  # noqa: N802
        self.do_GET()

    def _method_not_allowed(self) -> None:
        self.close_connection = True
        self._error(405, "method not allowed", {"Allow": "GET, POST"})

    do_PUT = do_DELETE = do_PATCH = _method_not_allowed  # noqa: N815

    def do_POST(self) -> None:  # noqa: N802
        path = self._path()
        if path not in (EVALUATION, EVALUATIONS):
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
        if length > MAX_BODY:
            self.close_connection = True
            self._error(413, "request body too large")
            return
        raw = self.rfile.read(length) if length > 0 else b""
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
            else:
                result = protocol.evaluate_batch(body, self.config.decide, self._item_error)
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
    parser.add_argument("--mode", choices=["agent", "todo"], default=os.environ.get("AUTHZEN_MODE", "agent"))
    parser.add_argument("--policy", default=os.environ.get("PTC_POLICY", "coding-agent-starter"))
    parser.add_argument("--host", default=os.environ.get("HOST", "0.0.0.0"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8080")))
    args = parser.parse_args(argv)
    try:
        config = Config(args.mode, args.policy, os.environ.get("AUTHZEN_API_KEY"),
                        os.environ.get("AUTHZEN_PUBLIC_URL"))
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
