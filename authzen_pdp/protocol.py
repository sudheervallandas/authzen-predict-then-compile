"""AuthZEN Authorization API 1.0 request handling, independent of HTTP.

Validation follows the spec: subject, action and resource are required, subject
and resource need string "type" and "id", action needs a string "name", and
properties and context, when present, are objects. Unknown fields are ignored.
"""

from __future__ import annotations

from typing import Any, Callable

from .agent import ToolCallError

SEMANTICS = ("execute_all", "deny_on_first_deny", "permit_on_first_permit")
MAX_EVALUATIONS = 1000


class BadRequest(ValueError):
    """The whole payload is invalid; the HTTP layer answers 400."""


class ItemError(ValueError):
    """One evaluation inside a batch is invalid; that decision is false."""


def _check_entity(value: Any, name: str, id_key: str, err: type[ValueError], where: str) -> None:
    if not isinstance(value, dict):
        raise err(f"{where}{name} must be an object")
    for key in ("type", id_key) if id_key == "id" else (id_key,):
        if key not in value:
            raise err(f"{where}{name}.{key} is required")
        if not isinstance(value[key], str):
            raise err(f"{where}{name}.{key} must be a string")
    if "properties" in value and not isinstance(value["properties"], dict):
        raise err(f"{where}{name}.properties must be an object")


def validate_single(req: Any, err: type[ValueError] = BadRequest, where: str = "") -> dict[str, Any]:
    if not isinstance(req, dict):
        raise err(f"{where}request must be a JSON object")
    for name in ("subject", "action", "resource"):
        if name not in req:
            raise err(f"{where}{name} is required")
    _check_entity(req["subject"], "subject", "id", err, where)
    _check_entity(req["resource"], "resource", "id", err, where)
    _check_entity(req["action"], "action", "name", err, where)
    if "context" in req and not isinstance(req["context"], dict):
        raise err(f"{where}context must be an object")
    return req


def _check_optional_default(body: dict[str, Any], name: str) -> None:
    if name not in body:
        return
    if name == "context":
        if not isinstance(body[name], dict):
            raise BadRequest("context must be an object")
        return
    _check_entity(body[name], name, "name" if name == "action" else "id", BadRequest, "")


def expand_batch(body: dict[str, Any]) -> tuple[list[dict[str, Any] | ItemError], str]:
    """Resolve defaults and return one entry per evaluation, plus the semantic.

    An entry is either a complete single-evaluation request or an ItemError.
    """
    options = body.get("options", {})
    if not isinstance(options, dict):
        raise BadRequest("options must be an object")
    semantic = options.get("evaluations_semantic", "execute_all")
    if semantic not in SEMANTICS:
        raise BadRequest("options.evaluations_semantic must be one of " + ", ".join(SEMANTICS))

    items = body.get("evaluations")
    if items is None or items == []:
        # Backwards compatible with a single evaluation request.
        return [validate_single(body)], semantic
    if not isinstance(items, list):
        raise BadRequest("evaluations must be an array")
    if len(items) > MAX_EVALUATIONS:
        raise BadRequest(f"evaluations must contain at most {MAX_EVALUATIONS} items")
    for name in ("subject", "action", "resource", "context"):
        _check_optional_default(body, name)

    resolved: list[dict[str, Any] | ItemError] = []
    for i, item in enumerate(items):
        where = f"evaluations[{i}]: "
        try:
            if not isinstance(item, dict):
                raise ItemError(where + "evaluation must be an object")
            merged: dict[str, Any] = {}
            for name in ("subject", "action", "resource", "context"):
                if name in item:
                    merged[name] = item[name]
                elif name in body:
                    merged[name] = body[name]
            resolved.append(validate_single(merged, ItemError, where))
        except ItemError as exc:
            resolved.append(exc)
    return resolved, semantic


Decider = Callable[[dict[str, Any]], dict[str, Any]]


def _safe_decide(decider: Decider, req: dict[str, Any]) -> dict[str, Any]:
    try:
        result = decider(req)
        if not isinstance(result, dict) or not isinstance(result.get("decision"), bool):
            raise RuntimeError("decider returned no boolean decision")
        return result
    except ToolCallError as exc:
        # Valid AuthZEN, but not a tool call this PDP can check: deny.
        return {"decision": False, "context": {"mode": "agent", "reason": str(exc)}}
    except Exception as exc:  # fail closed: an error is never a permit
        return {
            "decision": False,
            "context": {"error": {"status": 500, "message": f"evaluation failed ({type(exc).__name__})"}},
        }


def evaluate_batch(body: dict[str, Any], decider: Decider, item_error: Callable[[Exception], dict[str, Any]],
                   strict_items: bool = False) -> dict[str, Any]:
    """Evaluate a batch.

    By default an evaluation that is incomplete once the top-level defaults are
    applied is answered with decision false. With strict_items, used by
    certification mode, it makes the whole request malformed and raises
    BadRequest, so the HTTP layer answers 400 (spec sections 7.1.1 and 10.1.1).
    """
    entries, semantic = expand_batch(body)
    if strict_items:
        for entry in entries:
            if isinstance(entry, ItemError):
                raise BadRequest(str(entry))
    if (body.get("evaluations") in (None, [])):
        return _safe_decide(decider, entries[0])  # type: ignore[arg-type]

    out: list[dict[str, Any]] = []
    for entry in entries:
        if isinstance(entry, ItemError):
            decision = item_error(entry)
        else:
            decision = _safe_decide(decider, entry)
        out.append(decision)
        if semantic == "deny_on_first_deny" and decision["decision"] is False:
            break
        if semantic == "permit_on_first_permit" and decision["decision"] is True:
            break
    return {"evaluations": out}
