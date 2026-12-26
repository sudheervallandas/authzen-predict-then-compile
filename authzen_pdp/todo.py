"""AuthZEN Todo interop scenario policy.

The scenario is a shared todo list with five users and four roles:

* viewer: can read todos and user info.
* editor: viewer, plus create todos, and update or delete todos they own.
* admin: editor, plus delete any todo.
* evil_genius: editor, plus update todos they don't own.

The users and roles come from the scenario description on authzen-interop.net.
Decisions here are plain role checks; they don't go through a
predict-then-compile policy, because the scenario is about users and todo
ownership, not agent tool calls.
"""

from __future__ import annotations

from typing import Any

# PID (the JWT "sub" the todo backend passes as subject.id) -> (email, roles)
USERS: dict[str, tuple[str, frozenset[str]]] = {
    "CiRmZDA2MTRkMy1jMzlhLTQ3ODEtYjdiZC04Yjk2ZjVhNTEwMGQSBWxvY2Fs": (
        "rick@the-citadel.com", frozenset({"admin", "evil_genius"})),
    "CiRmZDE2MTRkMy1jMzlhLTQ3ODEtYjdiZC04Yjk2ZjVhNTEwMGQSBWxvY2Fs": (
        "morty@the-citadel.com", frozenset({"editor"})),
    "CiRmZDI2MTRkMy1jMzlhLTQ3ODEtYjdiZC04Yjk2ZjVhNTEwMGQSBWxvY2Fs": (
        "summer@the-smiths.com", frozenset({"editor"})),
    "CiRmZDM2MTRkMy1jMzlhLTQ3ODEtYjdiZC04Yjk2ZjVhNTEwMGQSBWxvY2Fs": (
        "beth@the-smiths.com", frozenset({"viewer"})),
    "CiRmZDQ2MTRkMy1jMzlhLTQ3ODEtYjdiZC04Yjk2ZjVhNTEwMGQSBWxvY2Fs": (
        "jerry@the-smiths.com", frozenset({"viewer"})),
}
_BY_EMAIL = {email: (email, roles) for email, roles in USERS.values()}

TODO_ACTIONS = frozenset({
    "can_read_user", "can_read_todos", "can_create_todo", "can_update_todo", "can_delete_todo",
})


def _lookup_user(subject: dict[str, Any]) -> tuple[str, frozenset[str]] | None:
    # Draft 01/02 payloads carry the PID in subject.id. Draft 00 payloads carry
    # the email in subject.id and the PID in the legacy subject.identity field.
    for key in (subject.get("id"), subject.get("identity")):
        if isinstance(key, str):
            if key in USERS:
                return USERS[key]
            if key in _BY_EMAIL:
                return _BY_EMAIL[key]
    return None


def _owner(resource: dict[str, Any]) -> str | None:
    props = resource.get("properties")
    if isinstance(props, dict) and isinstance(props.get("ownerID"), str):
        return props["ownerID"]
    # Draft 00 payloads put ownerID directly on the resource.
    if isinstance(resource.get("ownerID"), str):
        return resource["ownerID"]
    return None


def decide(request: dict[str, Any]) -> dict[str, Any]:
    """Return an AuthZEN decision for one todo-scenario request. Unknown = deny."""
    user = _lookup_user(request["subject"])
    action = request["action"]["name"]
    resource = request["resource"]

    def out(decision: bool, reason: str) -> dict[str, Any]:
        return {"decision": decision, "context": {"reason": reason, "mode": "todo"}}

    if user is None:
        return out(False, "unknown subject")
    email, roles = user
    if action not in TODO_ACTIONS:
        return out(False, "unknown action")

    if action in ("can_read_user", "can_read_todos"):
        return out(True, "every role can read")

    can_edit = bool(roles & {"editor", "admin", "evil_genius"})
    if action == "can_create_todo":
        return out(can_edit, "editors, admins and evil_genius can create todos"
                   if can_edit else "viewers cannot create todos")

    owner = _owner(resource)
    owns = owner is not None and owner == email
    if action == "can_update_todo":
        if "evil_genius" in roles:
            return out(True, "evil_genius can update any todo")
        if can_edit and owns:
            return out(True, "editors can update their own todos")
        return out(False, "not allowed to update this todo")
    # can_delete_todo
    if "admin" in roles:
        return out(True, "admins can delete any todo")
    if can_edit and owns:
        return out(True, "editors can delete their own todos")
    return out(False, "not allowed to delete this todo")
