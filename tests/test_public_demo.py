"""Tests for the public demo settings: health check, body limit, rate limit, CORS."""

from __future__ import annotations

import http.client
import json
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from authzen_pdp.server import Config, RateLimiter, make_server  # noqa: E402

EVAL = "/access/v1/evaluation"
MORTY = "CiRmZDE2MTRkMy1jMzlhLTQ3ODEtYjdiZC04Yjk2ZjVhNTEwMGQSBWxvY2Fs"

TODO_READ = {
    "subject": {"type": "user", "id": MORTY},
    "action": {"name": "can_read_todos"},
    "resource": {"type": "todo", "id": "1"},
}


class Client:
    def __init__(self, port: int):
        self.port = port

    def request(self, method, path, body=None, headers=None, raw=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        hdrs = dict(headers or {})
        data = raw
        if body is not None:
            data = json.dumps(body).encode()
            hdrs.setdefault("Content-Type", "application/json")
        conn.request(method, path, body=data, headers=hdrs)
        resp = conn.getresponse()
        payload = resp.read()
        out = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        if out.get("content-type", "").startswith("application/json") and payload:
            payload = json.loads(payload)
        return resp.status, payload, out


def serve(config):
    httpd = make_server(config, "127.0.0.1", 0)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd


@pytest.fixture
def start():
    servers = []

    def _start(config):
        httpd = serve(config)
        servers.append(httpd)
        return Client(httpd.server_address[1])

    yield _start
    for httpd in servers:
        httpd.shutdown()
        httpd.server_close()


def todo_config(**demo):
    return Config("todo").configure_demo(**demo)


# ---------------------------------------------------------------- healthz

def test_healthz_returns_200_json(start):
    client = start(todo_config())
    status, body, headers = client.request("GET", "/healthz")
    assert status == 200
    assert headers["content-type"] == "application/json"
    assert body == {"status": "ok", "mode": "todo"}
    assert headers["x-content-type-options"] == "nosniff"


def test_healthz_not_rate_limited(start):
    client = start(todo_config(rate_limit=2))
    for _ in range(10):
        status, _, _ = client.request("GET", "/healthz")
        assert status == 200


# ---------------------------------------------------------------- body size

def test_default_body_limit_is_one_mib(start):
    client = start(todo_config())
    status, _, _ = client.request("POST", EVAL, raw=b"{}", headers={
        "Content-Type": "application/json", "Content-Length": "1048577"})
    assert status == 413


def test_configured_body_limit_rejects_larger_body(start):
    client = start(todo_config(max_body=1024))
    big = dict(TODO_READ, context={"pad": "x" * 2000})
    status, body, _ = client.request("POST", EVAL, big)
    assert status == 413
    assert body == b"request body too large"


def test_configured_body_limit_allows_smaller_body(start):
    client = start(todo_config(max_body=1024))
    status, body, _ = client.request("POST", EVAL, TODO_READ)
    assert status == 200
    assert body == {"decision": True}


def test_body_at_exact_limit_is_accepted(start):
    raw = json.dumps(TODO_READ).encode()
    client = start(todo_config(max_body=len(raw)))
    status, body, _ = client.request("POST", EVAL, raw=raw, headers={"Content-Type": "application/json"})
    assert status == 200 and body == {"decision": True}


def test_negative_content_length_is_400(start):
    client = start(todo_config())
    status, _, _ = client.request("POST", EVAL, raw=b"{}", headers={
        "Content-Type": "application/json", "Content-Length": "-1"})
    assert status == 400


def test_short_body_is_400(start):
    client = start(todo_config())
    with socket.create_connection(("127.0.0.1", client.port), timeout=5) as sock:
        sock.sendall(b"POST /access/v1/evaluation HTTP/1.1\r\nHost: x\r\n"
                     b"Content-Type: application/json\r\nContent-Length: 50\r\n\r\n{}")
        sock.shutdown(socket.SHUT_WR)
        data = b""
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
    assert data.startswith(b"HTTP/1.1 400"), data


# ---------------------------------------------------------------- rate limit

def test_rate_limit_off_by_default(start):
    client = start(todo_config())
    for _ in range(50):
        status, _, _ = client.request("POST", EVAL, TODO_READ)
        assert status == 200


def test_rate_limit_returns_429_with_retry_after(start):
    client = start(todo_config(rate_limit=3, rate_window=60))
    for _ in range(3):
        status, _, _ = client.request("POST", EVAL, TODO_READ)
        assert status == 200
    status, body, headers = client.request("POST", EVAL, TODO_READ)
    assert status == 429
    assert body == b"too many requests"
    assert 1 <= int(headers["retry-after"]) <= 60
    # Other routes are limited too, not just evaluations.
    status, _, _ = client.request("GET", "/.well-known/authzen-configuration")
    assert status == 429


def test_rate_limit_window_expires(start):
    client = start(todo_config(rate_limit=1, rate_window=1))
    assert client.request("POST", EVAL, TODO_READ)[0] == 200
    assert client.request("POST", EVAL, TODO_READ)[0] == 429
    time.sleep(1.1)
    assert client.request("POST", EVAL, TODO_READ)[0] == 200


def test_rate_limit_is_per_client_ip_behind_trusted_proxy(start):
    client = start(todo_config(rate_limit=1, trust_proxy=True))
    a = {"X-Forwarded-For": "198.51.100.1"}
    b = {"X-Forwarded-For": "203.0.113.7, 198.51.100.2"}
    assert client.request("POST", EVAL, TODO_READ, headers=a)[0] == 200
    assert client.request("POST", EVAL, TODO_READ, headers=a)[0] == 429
    assert client.request("POST", EVAL, TODO_READ, headers=b)[0] == 200


def test_forwarded_for_ignored_when_proxy_not_trusted(start):
    client = start(todo_config(rate_limit=1))
    assert client.request("POST", EVAL, TODO_READ, headers={"X-Forwarded-For": "198.51.100.1"})[0] == 200
    # A different forged header doesn't buy a fresh bucket.
    assert client.request("POST", EVAL, TODO_READ, headers={"X-Forwarded-For": "198.51.100.2"})[0] == 429


def test_spoofed_prefix_in_forwarded_for_does_not_reset_limit(start):
    client = start(todo_config(rate_limit=1, trust_proxy=True))
    assert client.request("POST", EVAL, TODO_READ, headers={"X-Forwarded-For": "198.51.100.9"})[0] == 200
    spoof = {"X-Forwarded-For": "192.0.2.55, 198.51.100.9"}
    assert client.request("POST", EVAL, TODO_READ, headers=spoof)[0] == 429


def test_fly_client_ip_only_trusted_on_fly(start, monkeypatch):
    monkeypatch.delenv("FLY_APP_NAME", raising=False)
    client = start(todo_config(rate_limit=1, trust_proxy=True))
    assert client.request("POST", EVAL, TODO_READ, headers={"Fly-Client-IP": "198.51.100.1"})[0] == 200
    assert client.request("POST", EVAL, TODO_READ, headers={"Fly-Client-IP": "198.51.100.2"})[0] == 429

    monkeypatch.setenv("FLY_APP_NAME", "demo")
    on_fly = start(todo_config(rate_limit=1, trust_proxy=True))
    assert on_fly.request("POST", EVAL, TODO_READ, headers={"Fly-Client-IP": "198.51.100.1"})[0] == 200
    assert on_fly.request("POST", EVAL, TODO_READ, headers={"Fly-Client-IP": "198.51.100.2"})[0] == 200
    assert on_fly.request("POST", EVAL, TODO_READ, headers={"Fly-Client-IP": "198.51.100.2"})[0] == 429


def test_rate_limiter_bounds_tracked_clients():
    limiter = RateLimiter(1, 60, max_clients=3)
    for i in range(10):
        assert limiter.check(f"client-{i}", now=100.0 + i)[0] is True
    assert len(limiter._hits) == 3


def test_rate_limiter_retry_after():
    limiter = RateLimiter(2, 10)
    assert limiter.check("a", now=0.0) == (True, 0)
    assert limiter.check("a", now=1.0) == (True, 0)
    allowed, retry = limiter.check("a", now=4.0)
    assert allowed is False and retry == 6
    assert limiter.check("a", now=10.5) == (True, 0)


# ---------------------------------------------------------------- CORS

def test_no_cors_headers_by_default(start):
    client = start(todo_config())
    status, _, headers = client.request("POST", EVAL, TODO_READ, headers={"Origin": "https://authzen-interop.net"})
    assert status == 200
    assert "access-control-allow-origin" not in headers
    status, _, _ = client.request("OPTIONS", EVAL, headers={"Origin": "https://authzen-interop.net"})
    assert status == 405


def test_cors_wildcard(start):
    client = start(todo_config(cors_origins=("*",)))
    status, _, headers = client.request("POST", EVAL, TODO_READ, headers={"Origin": "https://example.org"})
    assert status == 200
    assert headers["access-control-allow-origin"] == "*"
    status, _, headers = client.request("GET", "/healthz", headers={"Origin": "https://example.org"})
    assert headers["access-control-allow-origin"] == "*"


def test_cors_allow_list(start):
    client = start(todo_config(cors_origins=("https://authzen-interop.net",)))
    status, _, headers = client.request("POST", EVAL, TODO_READ, headers={"Origin": "https://authzen-interop.net"})
    assert status == 200
    assert headers["access-control-allow-origin"] == "https://authzen-interop.net"
    assert headers["vary"] == "Origin"

    status, _, headers = client.request("POST", EVAL, TODO_READ, headers={"Origin": "https://evil.example"})
    assert status == 200
    assert "access-control-allow-origin" not in headers


def test_cors_preflight(start):
    client = start(todo_config(cors_origins=("https://authzen-interop.net",)))
    status, body, headers = client.request("OPTIONS", EVAL, headers={
        "Origin": "https://authzen-interop.net",
        "Access-Control-Request-Method": "POST",
        "Access-Control-Request-Headers": "content-type",
    })
    assert status == 204
    assert body == b""
    assert headers["access-control-allow-origin"] == "https://authzen-interop.net"
    assert "POST" in headers["access-control-allow-methods"]
    assert "Content-Type" in headers["access-control-allow-headers"]
    assert "Authorization" in headers["access-control-allow-headers"]

    status, _, headers = client.request("OPTIONS", EVAL, headers={"Origin": "https://evil.example"})
    assert status == 204
    assert "access-control-allow-origin" not in headers


def test_cors_on_error_responses(start):
    client = start(todo_config(cors_origins=("*",), max_body=10))
    status, _, headers = client.request("POST", EVAL, TODO_READ, headers={"Origin": "https://example.org"})
    assert status == 413
    assert headers["access-control-allow-origin"] == "*"


# ---------------------------------------------------------------- env config

def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def run_server(extra_env):
    port = free_port()
    env = dict(os.environ, AUTHZEN_MODE="todo", **extra_env)
    proc = subprocess.Popen([sys.executable, "-m", "authzen_pdp", "--host", "127.0.0.1", "--port", str(port)],
                            cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return proc, port


def wait_up(port, proc):
    for _ in range(100):
        if proc.poll() is not None:
            return False
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def test_env_settings_apply_on_startup():
    proc, port = run_server({
        "AUTHZEN_MAX_BODY_BYTES": "1024",
        "AUTHZEN_RATE_LIMIT": "2",
        "AUTHZEN_CORS_ORIGINS": "https://authzen-interop.net",
    })
    try:
        assert wait_up(port, proc), proc.stderr.read() if proc.poll() is not None else "no start"
        client = Client(port)
        origin = {"Origin": "https://authzen-interop.net"}
        status, _, headers = client.request("GET", "/healthz", headers=origin)
        assert status == 200 and headers["access-control-allow-origin"] == "https://authzen-interop.net"
        assert client.request("POST", EVAL, TODO_READ)[0] == 200
        assert client.request("POST", EVAL, TODO_READ)[0] == 200
        assert client.request("POST", EVAL, TODO_READ)[0] == 429
    finally:
        proc.terminate()
        proc.wait(timeout=5)


def test_env_body_limit_applies_on_startup():
    proc, port = run_server({"AUTHZEN_MAX_BODY_BYTES": "1024"})
    try:
        assert wait_up(port, proc)
        client = Client(port)
        big = dict(TODO_READ, context={"pad": "x" * 2000})
        assert client.request("POST", EVAL, big)[0] == 413
        assert client.request("POST", EVAL, TODO_READ)[0] == 200
    finally:
        proc.terminate()
        proc.wait(timeout=5)


@pytest.mark.parametrize("env", [
    {"AUTHZEN_MAX_BODY_BYTES": "lots"},
    {"AUTHZEN_MAX_BODY_BYTES": "0"},
    {"AUTHZEN_RATE_LIMIT": "-5"},
    {"AUTHZEN_RATE_WINDOW": "0"},
])
def test_bad_env_settings_refuse_to_start(env):
    proc, _ = run_server(env)
    _, err = proc.communicate(timeout=10)
    assert proc.returncode == 2
    assert b"cannot start" in err
