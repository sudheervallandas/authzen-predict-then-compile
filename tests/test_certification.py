"""Tests for certification mode: the OpenID AuthZEN 1.0 certification fixture.

The cases follow the AuthZEN Authorization API 1.0 Certification Scenario and
the modules of the OpenID Foundation conformance suite test plans:
authzen-pdp-evaluation-test-plan, authzen-pdp-evaluations-test-plan,
authzen-pdp-subject-search-test-plan, authzen-pdp-resource-search-test-plan,
authzen-pdp-action-search-test-plan and authzen-pdp-discovery-test-plan.
"""

from __future__ import annotations

import http.client
import json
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
S_RES = "/access/v1/search/resource"
S_ACT = "/access/v1/search/action"
META = "/.well-known/authzen-configuration"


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
        if out.get("content-type", "").startswith("application/json"):
            parsed = json.loads(payload) if payload else None
        else:
            parsed = payload
        return resp.status, parsed, out

    def post(self, path, body, **kw):
        return self.request("POST", path, body, **kw)


def _serve(config):
    httpd = make_server(config, "127.0.0.1", 0)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd


@pytest.fixture(scope="module")
def cert():
    httpd = _serve(Config("certification"))
    yield Client(httpd.server_address[1])
    httpd.shutdown()
    httpd.server_close()


@pytest.fixture(scope="module")
def todo():
    httpd = _serve(Config("todo"))
    yield Client(httpd.server_address[1])
    httpd.shutdown()
    httpd.server_close()


@pytest.fixture(scope="module")
def agent():
    httpd = _serve(Config("agent"))
    yield Client(httpd.server_address[1])
    httpd.shutdown()
    httpd.server_close()


def ev(subject="alice", action="read", resource="record-1", **props):
    req = {
        "subject": {"type": "user", "id": subject},
        "action": {"name": action},
        "resource": {"type": "record", "id": resource},
    }
    for key, value in props.items():
        entity, prop = key.split("__")
        req[entity].setdefault("properties", {})[prop] = value
    return req


# --- fixture decisions (certification profile section 4.4) ------------------

RULES = [
    (1, ev("alice", "read", "record-1"), True),
    (2, ev("alice", "write", "record-1"), True),
    (3, ev("bob", "read", "record-1"), True),
    (4, ev("bob", "write", "record-1"), False),
    (5, ev("alice", "write", "record-2", resource__status="archived"), False),
    (6, ev("bob", "write", "record-2", subject__role="admin", resource__status="archived"), True),
    (7, ev("alice", "delete", "record-1", action__soft=True), True),
    (8, ev("alice", "delete", "record-1", action__soft=False), False),
    (9, ev("alice", "read", "record-2"), True),
]


@pytest.mark.parametrize("rule,req,expected", RULES, ids=[f"rule-{r[0]}" for r in RULES])
def test_fixture_rules(cert, rule, req, expected):
    status, body, headers = cert.post(EVAL, req)
    assert status == 200
    assert headers["content-type"] == "application/json"
    assert body == {"decision": expected}


@pytest.mark.parametrize("rule,req,expected", RULES, ids=[f"rule-{r[0]}" for r in RULES])
def test_fixture_rules_hold_with_context(cert, rule, req, expected):
    req = dict(req, context={"time": "2025-06-27T18:03-07:00", "ip": "192.168.1.1"})
    assert cert.post(EVAL, req)[1] == {"decision": expected}


def test_core_rules_ignore_unrelated_properties(cert):
    req = ev("alice", "read", "record-1", subject__department="sales", resource__owner="bob")
    assert cert.post(EVAL, req)[1] == {"decision": True}


def test_archived_status_from_fixture_when_property_missing(cert):
    # record-2 is archived in the fixture, so alice cannot write it even
    # without the status property, and bob (an admin) can.
    assert cert.post(EVAL, ev("alice", "write", "record-2"))[1] == {"decision": False}
    assert cert.post(EVAL, ev("bob", "write", "record-2"))[1] == {"decision": True}


def test_unknown_entities_denied(cert):
    assert cert.post(EVAL, ev("mallory", "read", "record-1"))[1] == {"decision": False}
    assert cert.post(EVAL, ev("alice", "read", "record-9"))[1] == {"decision": False}
    assert cert.post(EVAL, ev("alice", "share", "record-1"))[1] == {"decision": False}
    req = ev("alice", "read", "record-1")
    req["resource"]["type"] = "spaceship"
    assert cert.post(EVAL, req)[1] == {"decision": False}


def test_delete_without_soft_is_denied(cert):
    assert cert.post(EVAL, ev("alice", "delete", "record-1"))[1] == {"decision": False}


def test_member_order_does_not_matter(cert):
    raw = b'{"resource": {"id": "record-1", "type": "record"}, "action": {"name": "read"}, "subject": {"id": "alice", "type": "user"}}'
    status, body, _ = cert.request("POST", EVAL, raw=raw, headers={"Content-Type": "application/json"})
    assert status == 200 and body == {"decision": True}


def test_property_value_types_and_null(cert):
    req = ev("alice", "read", "record-1")
    req["subject"]["properties"] = {"text": "v", "count": 1, "enabled": True, "list": [1, "two"],
                                    "nested": {"k": "v"}, "nickname": None}
    status, body, _ = cert.post(EVAL, req)
    assert status == 200 and body == {"decision": True}


def test_unknown_fields_ignored(cert):
    req = ev("alice", "read", "record-1")
    req["extra"] = 1
    req["subject"]["extra"] = 1
    req["action"]["extra"] = 1
    req["resource"]["extra"] = 1
    assert cert.post(EVAL, req)[1] == {"decision": True}


def test_idempotent(cert):
    results = [cert.post(EVAL, ev("bob", "write", "record-1"))[1] for _ in range(3)]
    assert results == [{"decision": False}] * 3


def test_content_type_with_charset(cert):
    raw = json.dumps(ev()).encode()
    status, body, _ = cert.request("POST", EVAL, raw=raw,
                                   headers={"Content-Type": "application/json; charset=utf-8"})
    assert status == 200 and body == {"decision": True}


# --- errors and transport ---------------------------------------------------

BAD_SINGLE = [
    {"action": {"name": "read"}, "resource": {"type": "record", "id": "record-1"}},
    {"subject": {"type": "user", "id": "alice"}, "resource": {"type": "record", "id": "record-1"}},
    {"subject": {"type": "user", "id": "alice"}, "action": {"name": "read"}},
    {"subject": {"type": "user"}, "action": {"name": "read"}, "resource": {"type": "record", "id": "record-1"}},
    {"subject": {"id": "alice"}, "action": {"name": "read"}, "resource": {"type": "record", "id": "record-1"}},
    {"subject": {"type": "user", "id": "alice"}, "action": {}, "resource": {"type": "record", "id": "record-1"}},
    {"subject": {"type": "user", "id": "alice"}, "action": {"name": "read"}, "resource": {"type": "record"}},
    {"subject": {"type": "user", "id": "alice"}, "action": {"name": "read"}, "resource": {"id": "record-1"}},
    {"subject": "alice", "action": {"name": "read"}, "resource": {"type": "record", "id": "record-1"}},
    {"subject": {"type": "user", "id": "alice"}, "action": "read", "resource": {"type": "record", "id": "record-1"}},
    {"subject": {"type": "user", "id": "alice"}, "action": {"name": 123}, "resource": {"type": "record", "id": "record-1"}},
    {"subject": {"type": "user", "id": "alice"}, "action": {"name": "read"}, "resource": "record-1"},
    dict(ev(), context="now"),
    dict(ev(), subject={"type": "user", "id": "alice", "properties": "x"}),
    [],
]


@pytest.mark.parametrize("bad", BAD_SINGLE)
def test_evaluation_bad_requests_are_400(cert, bad):
    status, _, headers = cert.post(EVAL, bad, headers={"X-Request-ID": "bad-1"})
    assert status == 400
    assert headers.get("x-request-id") == "bad-1"


@pytest.mark.parametrize("path", [EVAL, EVALS, S_SUBJ, S_RES, S_ACT])
def test_transport_errors(cert, path):
    status, _, h = cert.request("POST", path, raw=b"{not json", headers={"Content-Type": "application/json", "X-Request-ID": "m"})
    assert status == 400 and h.get("x-request-id") == "m"
    status, _, h = cert.request("POST", path, raw=b"", headers={"Content-Type": "application/json", "X-Request-ID": "e"})
    assert status == 400 and h.get("x-request-id") == "e"
    status, _, _ = cert.request("POST", path, raw=b"[]", headers={"Content-Type": "application/json"})
    assert status == 400
    status, _, _ = cert.request("POST", path, raw=json.dumps(ev()).encode(), headers={"Content-Type": "text/plain"})
    assert status == 415
    status, _, _ = cert.request("POST", path, raw=json.dumps(ev()).encode())
    assert status in (400, 415)
    status, _, h = cert.request("GET", path, headers={"X-Request-ID": "g"})
    assert status == 405 and h.get("allow") == "POST" and h.get("x-request-id") == "g"
    status, _, h = cert.request("PUT", path, raw=b"{}", headers={"Content-Type": "application/json"})
    assert status == 405 and "POST" in h.get("allow", "")


def test_request_id_echoed_on_success(cert):
    _, _, h = cert.post(EVAL, ev(), headers={"X-Request-ID": "ok-1"})
    assert h.get("x-request-id") == "ok-1"
    _, _, h = cert.post(EVAL, ev())
    assert "x-request-id" not in h


# --- batch ------------------------------------------------------------------

def test_batch_structure_and_order(cert):
    body = {"subject": {"type": "user", "id": "bob"}, "resource": {"type": "record", "id": "record-1"},
            "evaluations": [{"action": {"name": "read"}}, {"action": {"name": "write"}}]}
    status, resp, _ = cert.post(EVALS, body)
    assert status == 200
    assert resp == {"evaluations": [{"decision": True}, {"decision": False}]}


def test_batch_default_semantic_continues_after_deny(cert):
    body = {"subject": {"type": "user", "id": "bob"}, "resource": {"type": "record", "id": "record-1"},
            "evaluations": [{"action": {"name": "write"}}, {"action": {"name": "read"}}]}
    assert cert.post(EVALS, body)[1] == {"evaluations": [{"decision": False}, {"decision": True}]}
    body["options"] = {"evaluations_semantic": "execute_all"}
    assert cert.post(EVALS, body)[1] == {"evaluations": [{"decision": False}, {"decision": True}]}


def test_batch_short_circuit_semantics(cert):
    body = {"subject": {"type": "user", "id": "bob"}, "resource": {"type": "record", "id": "record-1"},
            "evaluations": [{"action": {"name": "write"}}, {"action": {"name": "read"}}],
            "options": {"evaluations_semantic": "deny_on_first_deny"}}
    assert cert.post(EVALS, body)[1] == {"evaluations": [{"decision": False}]}
    body["options"] = {"evaluations_semantic": "permit_on_first_permit"}
    assert cert.post(EVALS, body)[1] == {"evaluations": [{"decision": False}, {"decision": True}]}
    body["options"] = {"evaluations_semantic": "first_applicable"}
    assert cert.post(EVALS, body)[0] == 400


def test_batch_properties(cert):
    body = {"subject": {"type": "user", "id": "alice"},
            "evaluations": [
                {"action": {"name": "delete", "properties": {"soft": True}}, "resource": {"type": "record", "id": "record-1"}},
                {"action": {"name": "delete", "properties": {"soft": False}}, "resource": {"type": "record", "id": "record-1"}},
            ]}
    assert cert.post(EVALS, body)[1] == {"evaluations": [{"decision": True}, {"decision": False}]}


def test_batch_fully_specified(cert):
    body = {"evaluations": [ev("alice", "read", "record-2"), ev("bob", "write", "record-1")]}
    assert cert.post(EVALS, body)[1] == {"evaluations": [{"decision": True}, {"decision": False}]}


def test_batch_context_inheritance(cert):
    body = {"subject": {"type": "user", "id": "alice"}, "action": {"name": "read"},
            "context": {"time": "2025-06-27T18:03-07:00"},
            "evaluations": [{"resource": {"type": "record", "id": "record-1"}},
                            {"resource": {"type": "record", "id": "record-2"}, "context": {"ip": "1.2.3.4"}}]}
    assert cert.post(EVALS, body)[1] == {"evaluations": [{"decision": True}, {"decision": True}]}


def test_batch_top_level_default_inheritance(cert):
    body = {"subject": {"type": "user", "id": "alice"}, "action": {"name": "write"},
            "resource": {"type": "record", "id": "record-1", "properties": {"status": "active"}},
            "evaluations": [{}, {"resource": {"type": "record", "id": "record-2", "properties": {"status": "archived"}}}]}
    assert cert.post(EVALS, body)[1] == {"evaluations": [{"decision": True}, {"decision": False}]}


def test_batch_override_replaces_default_whole(cert):
    body = {"subject": {"type": "user", "id": "bob", "properties": {"role": "admin"}},
            "action": {"name": "write"},
            "resource": {"type": "record", "id": "record-2", "properties": {"status": "archived"}},
            "evaluations": [{}, {"subject": {"type": "user", "id": "alice"}}]}
    assert cert.post(EVALS, body)[1] == {"evaluations": [{"decision": True}, {"decision": False}]}


def test_batch_backwards_compatible_single(cert):
    assert cert.post(EVALS, ev())[1] == {"decision": True}
    assert cert.post(EVALS, dict(ev(), evaluations=[]))[1] == {"decision": True}


BATCH_400 = [
    {"subject": {"type": "user", "id": "alice"}, "action": {"name": "read"},
     "resource": {"type": "record", "id": "record-1"}, "options": {"evaluations_semantic": "execute_all"},
     "evaluations": [{}, {"resource": {"type": "record"}}]},
    {"subject": {"type": "user", "id": "alice"}, "action": {"name": "read"},
     "options": {"evaluations_semantic": "execute_all"},
     "evaluations": [{"resource": {"type": "record", "id": "record-1"}}, {}]},
    {"subject": {"type": "user", "id": "alice"}, "action": {"name": "read"},
     "evaluations": [{"resource": {"type": "record", "id": "record-1"}}, "x"]},
    {"action": {"name": "read"}, "resource": {"type": "record", "id": "record-1"}, "evaluations": [{}]},
    {"subject": "alice", "action": {"name": "read"}, "evaluations": [{"resource": {"type": "record", "id": "record-1"}}]},
    {"subject": {"id": "alice"}, "action": {"name": "read"}, "evaluations": [{"resource": {"type": "record", "id": "record-1"}}]},
    {"subject": {"type": "user", "id": "alice"}, "action": {"name": 5},
     "evaluations": [{"resource": {"type": "record", "id": "record-1"}}]},
    dict(ev(), evaluations="x"),
    dict(ev(), evaluations={}, resource={"type": "record", "id": "record-1"}),
    dict(ev(), evaluations=[{}], options="x"),
    dict(ev(), evaluations=[{}], context="x"),
    {"subject": {"type": "user", "id": "bob"}, "resource": {"type": "record", "id": "record-1"},
     "options": {"evaluations_semantic": "deny_on_first_deny"},
     "evaluations": [{"action": {"name": "read"}}, {"action": {"name": "write"}, "resource": {"type": "record"}}]},
]


@pytest.mark.parametrize("body", BATCH_400)
def test_batch_malformed_items_make_whole_request_400(cert, body):
    status, _, h = cert.post(EVALS, body, headers={"X-Request-ID": "b"})
    assert status == 400
    assert h.get("x-request-id") == "b"


def test_batch_unknown_fields_ignored(cert):
    body = {"subject": {"type": "user", "id": "alice"}, "action": {"name": "read"}, "extra": 1,
            "options": {"extra": 2}, "evaluations": [{"resource": {"type": "record", "id": "record-1"}, "extra": 3}]}
    assert cert.post(EVALS, body)[1] == {"evaluations": [{"decision": True}]}


def test_todo_and_agent_keep_item_errors_as_deny(todo, agent):
    body = {"subject": {"type": "user", "id": "bob"}, "resource": {"type": "todo", "id": "1"},
            "evaluations": [{"action": {"name": "read"}}, {}]}
    status, resp, _ = todo.post(EVALS, body)
    assert status == 200
    assert resp["evaluations"][1]["decision"] is False


# --- search -----------------------------------------------------------------

def ids(resp, key="id"):
    return sorted(r[key] for r in resp["results"])


def test_subject_search_core(cert):
    req = {"subject": {"type": "user"}, "action": {"name": "read"}, "resource": {"type": "record", "id": "record-1"}}
    status, resp, h = cert.post(S_SUBJ, req)
    assert status == 200 and h["content-type"] == "application/json"
    assert ids(resp) == ["alice", "bob"]
    assert all(r["type"] == "user" for r in resp["results"])
    with_ctx = dict(req, context={"time": "2025-06-27T18:03-07:00"})
    assert cert.post(S_SUBJ, with_ctx)[1] == resp
    with_id = dict(req, subject={"type": "user", "id": "alice"})
    assert cert.post(S_SUBJ, with_id)[1] == resp


def test_subject_search_properties(cert):
    req = {"subject": {"type": "user"}, "action": {"name": "write"},
           "resource": {"type": "record", "id": "record-2", "properties": {"status": "archived"}}}
    assert ids(cert.post(S_SUBJ, req)[1]) == ["bob"]


def test_subject_search_denied_bob_excluded_for_write_record_1(cert):
    req = {"subject": {"type": "user"}, "action": {"name": "write"}, "resource": {"type": "record", "id": "record-1"}}
    assert ids(cert.post(S_SUBJ, req)[1]) == ["alice"]


def test_resource_search_core(cert):
    req = {"subject": {"type": "user", "id": "alice"}, "action": {"name": "read"}, "resource": {"type": "record"}}
    status, resp, _ = cert.post(S_RES, req)
    assert status == 200
    assert ids(resp) == ["record-1", "record-2"]
    assert all(r["type"] == "record" for r in resp["results"])
    assert cert.post(S_RES, dict(req, context={"ip": "192.168.1.1"}))[1] == resp
    assert cert.post(S_RES, dict(req, resource={"type": "record", "id": "record-1"}))[1] == resp


def test_resource_search_properties(cert):
    req = {"subject": {"type": "user", "id": "bob", "properties": {"role": "admin"}},
           "action": {"name": "write"}, "resource": {"type": "record"}}
    assert ids(cert.post(S_RES, req)[1]) == ["record-2"]


def test_action_search_core(cert):
    req = {"subject": {"type": "user", "id": "alice"}, "resource": {"type": "record", "id": "record-1"}}
    status, resp, _ = cert.post(S_ACT, req)
    assert status == 200
    assert ids(resp, "name") == ["read", "write"]
    assert cert.post(S_ACT, dict(req, context={"ip": "192.168.1.1"}))[1] == resp
    # An action sent to Action Search is ignored.
    assert cert.post(S_ACT, dict(req, action={"name": "read"}))[1] == resp
    assert cert.post(S_ACT, dict(req, action="read"))[1] == resp


def test_action_search_properties(cert):
    req = {"subject": {"type": "user", "id": "bob", "properties": {"role": "admin"}},
           "resource": {"type": "record", "id": "record-2", "properties": {"status": "archived"}}}
    assert "write" in ids(cert.post(S_ACT, req)[1], "name")


def test_action_search_denied_write_excluded_for_bob(cert):
    req = {"subject": {"type": "user", "id": "bob"}, "resource": {"type": "record", "id": "record-1"}}
    assert ids(cert.post(S_ACT, req)[1], "name") == ["read"]


@pytest.mark.parametrize("path,req", [
    (S_SUBJ, {"subject": {"type": "user"}, "action": {"name": "read"}, "resource": {"type": "record", "id": "record-1"}}),
    (S_RES, {"subject": {"type": "user", "id": "alice"}, "action": {"name": "read"}, "resource": {"type": "record"}}),
    (S_ACT, {"subject": {"type": "user", "id": "alice"}, "resource": {"type": "record", "id": "record-1"}}),
])
def test_search_page_limit_accepted_and_no_paging(cert, path, req):
    status, resp, _ = cert.post(path, dict(req, page={"limit": 1}))
    assert status == 200
    assert "page" not in resp
    status, _, _ = cert.post(path, dict(req, page={"limit": 1, "token": "abc", "extra": 1}))
    assert status == 200
    status, _, _ = cert.post(path, dict(req, page="x"))
    assert status == 400


def test_search_unknown_identifier_or_type_returns_results_array(cert):
    status, resp, _ = cert.post(S_ACT, {"subject": {"type": "user", "id": "nonexistent-user"},
                                        "resource": {"type": "record", "id": "record-1"}})
    assert status == 200 and resp == {"results": []}
    status, resp, _ = cert.post(S_SUBJ, {"subject": {"type": "spaceship"}, "action": {"name": "read"},
                                         "resource": {"type": "record", "id": "record-1"}})
    assert status == 200 and resp == {"results": []}
    status, resp, _ = cert.post(S_RES, {"subject": {"type": "user", "id": "nobody"}, "action": {"name": "read"},
                                        "resource": {"type": "record"}})
    assert status == 200 and resp == {"results": []}
    status, resp, _ = cert.post(S_RES, {"subject": {"type": "user", "id": "alice"}, "action": {"name": "read"},
                                        "resource": {"type": "planet"}})
    assert status == 200 and resp == {"results": []}


SEARCH_400 = [
    (S_SUBJ, {"subject": {"type": "user"}, "resource": {"type": "record", "id": "record-1"}}),
    (S_RES, {"action": {"name": "read"}, "resource": {"type": "record"}}),
    (S_ACT, {"subject": {"type": "user", "id": "alice"}}),
    (S_SUBJ, {"subject": {"type": "user"}, "action": {"name": "read"}, "resource": {"type": "record"}}),
    (S_RES, {"subject": {"type": "user"}, "action": {"name": "read"}, "resource": {"type": "record"}}),
    (S_ACT, {"subject": {"type": "user"}, "resource": {"type": "record", "id": "record-1"}}),
    (S_SUBJ, {"action": {"name": "read"}, "resource": {"type": "record", "id": "record-1"}}),
    (S_RES, {"subject": {"type": "user", "id": "alice"}, "resource": {"type": "record"}}),
    (S_ACT, {"resource": {"type": "record", "id": "record-1"}}),
    (S_SUBJ, {"subject": "user", "action": {"name": "read"}, "resource": {"type": "record", "id": "record-1"}}),
    (S_RES, {"subject": {"type": "user", "id": "alice"}, "action": "read", "resource": {"type": "record"}}),
    (S_RES, {"subject": {"type": "user", "id": "alice"}, "action": {"name": 1}, "resource": {"type": "record"}}),
    (S_ACT, {"subject": {"type": "user", "id": 7}, "resource": {"type": "record", "id": "record-1"}}),
    (S_ACT, {"subject": {"type": "user", "id": "alice"}, "resource": "record-1"}),
    (S_SUBJ, {"subject": {"type": "user"}, "action": {"name": "read"}, "resource": {"id": "record-1"}}),
    (S_RES, {"subject": {"id": "alice"}, "action": {"name": "read"}, "resource": {"type": "record"}}),
    (S_ACT, {"subject": {"id": "alice"}, "resource": {"type": "record", "id": "record-1"}}),
    (S_ACT, {"subject": {"type": "user", "id": "alice"}, "resource": {"type": "record"}}),
    (S_SUBJ, {"subject": {"type": "user"}, "action": {"name": "read"},
              "resource": {"type": "record", "id": "record-1"}, "context": "now"}),
    (S_RES, {"subject": {"type": "user", "id": "alice"}, "action": {"name": "read"},
             "resource": {"type": "record"}, "context": "now"}),
    (S_ACT, {"subject": {"type": "user", "id": "alice"}, "resource": {"type": "record", "id": "record-1"},
             "context": "now"}),
]


@pytest.mark.parametrize("path,body", SEARCH_400)
def test_search_bad_requests_are_400(cert, path, body):
    status, _, h = cert.post(path, body, headers={"X-Request-ID": "s"})
    assert status == 400
    assert h.get("x-request-id") == "s"


def test_search_unknown_fields_ignored(cert):
    req = {"subject": {"type": "user", "extra": 1}, "action": {"name": "read"},
           "resource": {"type": "record", "id": "record-1"}, "extra": True}
    assert ids(cert.post(S_SUBJ, req)[1]) == ["alice", "bob"]


def test_search_results_evaluate_to_permit(cert):
    # Every returned entity, evaluated again, is permitted (spec section 8.1).
    checks = [
        (S_SUBJ, {"subject": {"type": "user"}, "action": {"name": "write"}, "resource": {"type": "record", "id": "record-1"}}, "subject"),
        (S_RES, {"subject": {"type": "user", "id": "bob"}, "action": {"name": "write"}, "resource": {"type": "record"}}, "resource"),
        (S_ACT, {"subject": {"type": "user", "id": "alice"}, "resource": {"type": "record", "id": "record-1"}}, "action"),
    ]
    for path, req, kind in checks:
        for item in cert.post(path, req)[1]["results"]:
            full = {"subject": req.get("subject"), "action": req.get("action"), "resource": req.get("resource")}
            full[kind] = item
            assert cert.post(EVAL, full)[1] == {"decision": True}, (kind, item)


# --- discovery and compatibility -------------------------------------------

def test_discovery_lists_search_endpoints(cert):
    status, body, h = cert.request("GET", META)
    assert status == 200 and h["content-type"] == "application/json"
    assert body["access_evaluation_endpoint"].endswith(EVAL)
    for key in ("search_subject_endpoint", "search_resource_endpoint", "search_action_endpoint"):
        assert key in body
    assert all(v for v in body.values())


def test_healthz_reports_mode(cert):
    assert cert.request("GET", "/healthz")[1] == {"status": "ok", "mode": "certification"}


@pytest.mark.parametrize("fixture", ["todo", "agent"])
def test_other_modes_do_not_expose_search(request, fixture):
    client = request.getfixturevalue(fixture)
    for path in (S_SUBJ, S_RES, S_ACT):
        assert client.post(path, {})[0] == 404
        assert client.request("GET", path)[0] == 404
    body = client.request("GET", META)[1]
    assert "search_subject_endpoint" not in body


def test_cli_rejects_unknown_mode():
    from authzen_pdp.server import main
    with pytest.raises(SystemExit):
        main(["--mode", "nope"])


def test_unknown_mode_rejected_by_config():
    with pytest.raises(ValueError):
        Config("nope")
