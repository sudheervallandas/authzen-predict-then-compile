"""Keep-alive handling when a request carries a body the handler doesn't read.

A GET with a JSON body used to get its 405 (or 200, or 404) without the body
being read, so the leftover bytes were parsed as the next request on the same
connection and the server answered 501 Unsupported method.
"""

from __future__ import annotations

import socket
import sys
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from authzen_pdp.server import Config, make_server  # noqa: E402

EVAL = "/access/v1/evaluation"
EVALS = "/access/v1/evaluations"
S_SUBJ = "/access/v1/search/subject"
META = "/.well-known/authzen-configuration"
BODY = (b'{"subject":{"type":"user","id":"alice"},"action":{"name":"read"},'
        b'"resource":{"type":"record","id":"record-1"}}')


def _serve(config):
    httpd = make_server(config, "127.0.0.1", 0)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd


@pytest.fixture(scope="module")
def port():
    httpd = _serve(Config("certification"))
    yield httpd.server_address[1]
    httpd.shutdown()
    httpd.server_close()


@pytest.fixture(scope="module")
def cors_port():
    config = Config("certification").configure_demo(cors_origins=("*",))
    httpd = _serve(config)
    yield httpd.server_address[1]
    httpd.shutdown()
    httpd.server_close()


def _request(method, path, body=b"", extra_headers=()):
    head = f"{method} {path} HTTP/1.1\r\nHost: localhost\r\n"
    if body:
        head += f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\n"
    for name, value in extra_headers:
        head += f"{name}: {value}\r\n"
    return head.encode() + b"\r\n" + body


def _read_response(sock, buf):
    """Read one response from a keep-alive connection. Returns (status, headers, buf)."""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(65536)
        if not chunk:
            raise AssertionError("connection closed before a full response arrived")
        buf += chunk
    head, buf = buf.split(b"\r\n\r\n", 1)
    lines = head.decode("latin-1").split("\r\n")
    status = int(lines[0].split()[1])
    headers = {}
    for line in lines[1:]:
        name, _, value = line.partition(":")
        headers[name.strip().lower()] = value.strip()
    length = int(headers.get("content-length", "0"))
    while len(buf) < length:
        chunk = sock.recv(65536)
        if not chunk:
            raise AssertionError("connection closed in the middle of a response body")
        buf += chunk
    return status, headers, buf[length:]


def _exchange(port, data):
    """Send raw bytes and read everything until the server closes or goes quiet."""
    sock = socket.create_connection(("127.0.0.1", port), timeout=5)
    try:
        sock.sendall(data)
        out = b""
        while True:
            try:
                chunk = sock.recv(65536)
            except socket.timeout:
                break
            if not chunk:
                break
            out += chunk
        return out
    finally:
        sock.close()


def _statuses(raw):
    statuses = []
    for line in raw.split(b"\r\n"):
        if line.startswith(b"HTTP/1.1 "):
            statuses.append(int(line.split()[1]))
    return statuses


def _assert_closed_without_501(raw, expected):
    statuses = _statuses(raw)
    assert statuses[0] == expected
    assert 501 not in statuses
    first_head = raw.split(b"\r\n\r\n", 1)[0].lower()
    assert b"\r\nconnection: close" in first_head


@pytest.mark.parametrize("method,path,expected", [
    ("GET", EVAL, 405),
    ("GET", EVALS, 405),
    ("GET", S_SUBJ, 405),
    ("GET", "/nope", 404),
    ("GET", META, 200),
    ("HEAD", EVAL, 405),
])
def test_get_with_body_closes_connection(port, method, path, expected):
    raw = _exchange(port, _request(method, path, BODY) + _request("GET", META))
    _assert_closed_without_501(raw, expected)


def test_chunked_get_with_body_closes_connection(port):
    chunked = (f"GET {EVAL} HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n"
               f"{len(BODY):x}\r\n").encode() + BODY + b"\r\n0\r\n\r\n"
    raw = _exchange(port, chunked + _request("GET", META))
    _assert_closed_without_501(raw, 405)


def test_options_with_body_closes_connection(cors_port):
    options = _request("OPTIONS", EVAL, BODY, [("Origin", "https://example.com")])
    raw = _exchange(cors_port, options + _request("GET", META))
    _assert_closed_without_501(raw, 204)


def test_plain_gets_stay_keep_alive(port):
    sock = socket.create_connection(("127.0.0.1", port), timeout=5)
    try:
        buf = b""
        for path in (META, "/healthz", EVAL, META):
            sock.sendall(_request("GET", path))
            status, headers, buf = _read_response(sock, buf)
            assert status == (405 if path == EVAL else 200)
            assert headers.get("connection", "").lower() != "close"
        # Content-Length: 0 means there is no body, so keep-alive is fine too.
        sock.sendall(_request("GET", META, extra_headers=[("Content-Length", "0")]))
        status, headers, buf = _read_response(sock, buf)
        assert status == 200
        assert headers.get("connection", "").lower() != "close"
    finally:
        sock.close()
