"""OpenID AuthZEN 1.0 certification fixture.

The certification profile (AuthZEN Authorization API 1.0 - Certification
Scenario, section 4) defines a small fixture that a PDP loads before it runs
the OpenID Foundation conformance suite:

* subjects: alice, and bob (an admin);
* resources: record-1 (active), and record-2 (archived);
* actions: read, write, and delete (soft or hard).

The policy below gives the nine decisions in section 4.4:

1. alice read record-1: permit
2. alice write record-1: permit
3. bob read record-1: permit
4. bob write record-1: deny
5. alice write an archived record: deny
6. an admin write an archived record: permit
7. alice soft-delete record-1: permit
8. alice hard-delete record-1: deny
9. alice read record-2: permit

Anything the fixture does not allow is denied. Search returns the fixture
entities that the same policy permits, so every search result evaluates to a
permit. Properties sent in the request win over the fixture's own values.
"""

from __future__ import annotations

from typing import Any

from .protocol import BadRequest

USERS = ("alice", "bob")
ADMINS = frozenset({"bob"})
RECORDS = {"record-1": "active", "record-2": "archived"}
ACTIONS = ("read", "write", "delete")

SEARCH_SUBJECT = "/access/v1/search/subject"
SEARCH_RESOURCE = "/access/v1/search/resource"
SEARCH_ACTION = "/access/v1/search/action"
SEARCH_PATHS = (SEARCH_SUBJECT, SEARCH_RESOURCE, SEARCH_ACTION)


def _props(entity: Any) -> dict[str, Any]:
    props = entity.get("properties") if isinstance(entity, dict) else None
    return props if isinstance(props, dict) else {}


def _is_admin(subject: dict[str, Any]) -> bool:
    role = _props(subject).get("role")
    if role is not None:
        return role == "admin"
    return subject.get("type") == "user" and subject.get("id") in ADMINS


def _status(resource: dict[str, Any]) -> str | None:
    status = _props(resource).get("status")
    if status is not None:
        return status if isinstance(status, str) else None
    if resource.get("type") == "record":
        return RECORDS.get(resource.get("id"))
    return None


def permitted(subject: dict[str, Any], action: dict[str, Any], resource: dict[str, Any]) -> bool:
    if subject.get("type") != "user" or resource.get("type") != "record":
        return False
    sid, rid, name = subject.get("id"), resource.get("id"), action.get("name")
    known_user = sid in USERS
    known_record = rid in RECORDS
    if name == "read":
        return known_user and known_record
    if name == "write":
        status = _status(resource)
        if status == "archived":
            return _is_admin(subject)
        if status == "active":
            return sid == "alice"
        return False
    if name == "delete":
        # Only a soft delete by alice on a known record is allowed, and only
        # when the request says it is soft.
        return sid == "alice" and known_record and _props(action).get("soft") is True
    return False


def decide(request: dict[str, Any]) -> dict[str, Any]:
    return {"decision": permitted(request["subject"], request["action"], request["resource"])}


# --- search ---------------------------------------------------------------

def _entity(body: dict[str, Any], name: str, *, need_id: bool, id_key: str = "id") -> dict[str, Any]:
    if name not in body:
        raise BadRequest(f"{name} is required")
    value = body[name]
    if not isinstance(value, dict):
        raise BadRequest(f"{name} must be an object")
    keys = (id_key,) if id_key == "name" else (("type", "id") if need_id else ("type",))
    for key in keys:
        if key not in value:
            raise BadRequest(f"{name}.{key} is required")
        if not isinstance(value[key], str):
            raise BadRequest(f"{name}.{key} must be a string")
    if "properties" in value and not isinstance(value["properties"], dict):
        raise BadRequest(f"{name}.properties must be an object")
    # An id on the searched-for entity is ignored (spec sections 8.4.1 and 8.5.1).
    if not need_id and id_key in value and not isinstance(value[id_key], str):
        raise BadRequest(f"{name}.{id_key} must be a string")
    return value


def validate_search(kind: str, body: dict[str, Any]) -> None:
    if kind == "subject":
        _entity(body, "subject", need_id=False)
        _entity(body, "action", need_id=True, id_key="name")
        _entity(body, "resource", need_id=True)
    elif kind == "resource":
        _entity(body, "subject", need_id=True)
        _entity(body, "action", need_id=True, id_key="name")
        _entity(body, "resource", need_id=False)
    else:
        _entity(body, "subject", need_id=True)
        _entity(body, "resource", need_id=True)
        # An action sent to Action Search is ignored (spec sections 8.6.1 and 10.1.1).
    if "context" in body and not isinstance(body["context"], dict):
        raise BadRequest("context must be an object")
    if "page" in body and not isinstance(body["page"], dict):
        raise BadRequest("page must be an object")


def search(kind: str, body: dict[str, Any]) -> dict[str, Any]:
    """Return every fixture entity of the requested kind that is permitted.

    The whole result set fits in one response, so no page object is returned.
    A page object in the request is accepted and ignored.
    """
    validate_search(kind, body)
    results: list[dict[str, Any]] = []
    if kind == "subject":
        if body["subject"]["type"] == "user":
            for sid in USERS:
                subject = {"type": "user", "id": sid}
                if permitted(subject, body["action"], body["resource"]):
                    results.append(subject)
    elif kind == "resource":
        if body["resource"]["type"] == "record":
            for rid in RECORDS:
                resource = {"type": "record", "id": rid}
                if permitted(body["subject"], body["action"], resource):
                    results.append(resource)
    else:
        # delete is left out: whether it is permitted depends on
        # action.properties.soft, which an Action Search request cannot carry
        # and a result cannot state. The suite neither requires nor rejects it.
        for name in ("read", "write"):
            if permitted(body["subject"], {"name": name}, body["resource"]):
                results.append({"name": name})
    return {"results": results}
