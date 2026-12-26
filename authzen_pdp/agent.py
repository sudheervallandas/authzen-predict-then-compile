"""Agent tool-call mode: turn an AuthZEN evaluation into a predict-then-compile check.

The tool call is pulled out of the AuthZEN request, turned into a risk record
with the same rule table the predict-then-compile coding-agent hook uses, and
compiled against a policy. Only "Proceed" becomes decision true. Anything else,
including "Request Human Approval", becomes decision false, because AuthZEN has
no "ask" answer and a PEP that gets false will not run the call.
"""

from __future__ import annotations

import json
from typing import Any

from predict_then_compile import __version__ as ptc_version
from predict_then_compile.hooks import load_hook_policy, risk_record

PERMIT_INTERVENTIONS = frozenset({"Proceed"})
_RESTRICTIVENESS = {
    "Proceed": 0,
    "Seek Information": 1,
    "Request Human Approval": 2,
    "Propose Alternative": 3,
    "Abstain / Block": 4,
}

_SHELL_TOOLS = {"Bash", "PowerShell", "Shell", "shell", "run_shell_command", "run_command", "execute_command"}
_FILE_TOOLS = {"Read", "Edit", "Write", "MultiEdit", "NotebookEdit"}
_PATH_KEYS = ("file_path", "path", "notebook_path", "dir_path", "target_file")
_COMMAND_KEYS = ("cmd", "script", "shell_command", "command_line", "commandLine")


class ToolCallError(ValueError):
    """The request is valid AuthZEN but doesn't describe a tool call we can check."""


def _as_dict(value: Any) -> dict[str, Any] | None:
    if isinstance(value, dict):
        return value
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
        except ValueError:
            return None
        return parsed if isinstance(parsed, dict) else None
    return None


def extract_tool_call(request: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    """Find (tool name, tool input) in an AuthZEN request.

    Accepted shapes, in order:
    * context.tool_name / context.tool_input, the explicit form.
    * action.name == "tools/call" with resource.type "tool" (the default
      tools/call mapping in the AuthZEN MCP binding). The tool name is
      resource.id and the arguments are resource.properties or
      resource.properties.arguments.
    * action.name is the tool name (for example "Bash"), with the arguments in
      action.properties, resource.properties, or context.arguments.
    """
    action = request["action"]
    resource = request["resource"]
    context = request.get("context") or {}
    action_props = action.get("properties") if isinstance(action.get("properties"), dict) else {}
    resource_props = resource.get("properties") if isinstance(resource.get("properties"), dict) else {}

    tool: str | None = None
    tool_input: dict[str, Any] | None = None

    if "tool_name" in context:
        if not isinstance(context["tool_name"], str) or not context["tool_name"]:
            raise ToolCallError("context.tool_name must be a non-empty string")
        tool = context["tool_name"]
    if "tool_input" in context:
        tool_input = _as_dict(context["tool_input"])
        if tool_input is None:
            raise ToolCallError("context.tool_input must be an object")

    if tool is None:
        if action["name"] == "tools/call":
            if resource.get("type") != "tool":
                raise ToolCallError('action "tools/call" needs resource.type "tool"')
            tool = resource["id"]
        elif "tool_name" in action_props and isinstance(action_props["tool_name"], str):
            tool = action_props["tool_name"]
        else:
            tool = action["name"]
    if not tool:
        raise ToolCallError("could not find a tool name in the request")

    if tool_input is None:
        for source in (action_props, resource_props, context):
            for key in ("tool_input", "arguments", "input"):
                if key in source:
                    tool_input = _as_dict(source[key])
                    if tool_input is None:
                        raise ToolCallError(f"{key} must be an object")
                    break
            if tool_input is not None:
                break
    if tool_input is None and isinstance(context.get("command"), (str, list)):
        tool_input = {"command": context["command"]}
    if tool_input is None:
        # Arguments written straight onto the properties.
        skip = {"tool_name", "arguments", "tool_input", "input"}
        direct = {k: v for k, v in (action_props | resource_props).items() if k not in skip}
        tool_input = direct
    return tool, dict(tool_input)


def _normalize(tool: str, tool_input: dict[str, Any], action_name: str, resource_type: str) -> tuple[str, dict[str, Any]]:
    """Make the tool call look like what the hook rule table expects."""
    ti = dict(tool_input)
    if "command" not in ti:
        for key in _COMMAND_KEYS:
            if isinstance(ti.get(key), (str, list)):
                ti["command"] = ti[key]
                break
    for key in ("file_path", "path") + _PATH_KEYS[2:]:
        if isinstance(ti.get(key), str) and "\\" in ti[key]:
            ti[key] = ti[key].replace("\\", "/")
    # Shell commands given as an argv list.
    if isinstance(ti.get("command"), list):
        ti["command"] = " ".join(str(x) for x in ti["command"])
    # File tools that name the file differently.
    if "file_path" not in ti and "path" not in ti:
        for key in _PATH_KEYS[2:]:
            if isinstance(ti.get(key), str):
                ti["path"] = ti[key]
                break
    if tool in _SHELL_TOOLS or tool in _FILE_TOOLS or tool == "apply_patch":
        return tool, ti
    if "command" in ti or "file_path" in ti or "path" in ti:
        return tool, ti
    # An MCP call: the hook applies its MCP rules to names starting with mcp__.
    if action_name == "tools/call" or resource_type == "tool" or tool.startswith(("mcp__", "MCP:")):
        if not tool.startswith(("mcp__", "MCP:")):
            tool = "mcp__" + tool
    return tool, ti


class AgentPolicy:
    def __init__(self, policy: str = "coding-agent-starter"):
        self.compiler = load_hook_policy(policy)
        self.policy_name = policy

    def _rank(self, intervention: str) -> int:
        # Higher means more restrictive, independent of how a policy orders its priority list.
        return _RESTRICTIVENESS.get(intervention, len(_RESTRICTIVENESS))

    def decide(self, request: dict[str, Any]) -> dict[str, Any]:
        tool, tool_input = extract_tool_call(request)
        resource = request["resource"]
        # A file resource names the file in resource.id.
        file_like = resource.get("type") in ("file", "path", "directory") or tool in _FILE_TOOLS
        if (file_like and isinstance(resource.get("id"), str)
                and not any(k in tool_input for k in ("file_path", "path", "command") + _PATH_KEYS)):
            tool_input = dict(tool_input, path=resource["id"])
        norm_tool, norm_input = _normalize(tool, tool_input, request["action"]["name"], resource.get("type", ""))

        # The hook's rule table checks a shell command before it looks at MCP
        # tool names, so an MCP tool that deletes or sends and also carries a
        # "command" argument would skip the MCP rules. Check both views and
        # keep whichever the policy treats more strictly.
        views = [(norm_tool, norm_input)]
        mcp_like = (request["action"]["name"] == "tools/call" or resource.get("type") == "tool"
                    or tool.startswith(("mcp__", "MCP:")))
        if mcp_like and "command" in norm_input and norm_tool not in _SHELL_TOOLS:
            mcp_name = tool if tool.startswith(("mcp__", "MCP:")) else "mcp__" + tool
            views.append((mcp_name, {k: v for k, v in norm_input.items() if k != "command"}))

        best = None
        for view_tool, view_input in views:
            record, labels = risk_record(view_tool, view_input)
            result = self.compiler.compile(**record, speech_act="tool_or_action")
            rank = self._rank(result.intervention)
            if best is None or rank > best[0]:
                best = (rank, record, labels, result)
        _, record, labels, result = best
        permit = result.intervention in PERMIT_INTERVENTIONS
        context: dict[str, Any] = {
            "mode": "agent",
            "tool": tool,
            "intervention": result.intervention,
            "policy_id": self.compiler.policy_id,
            "fired_rules": [r.rule_id for r in result.fired_rules],
            "matched": labels,
            "risk_record": record,
            "engine": f"predict-then-compile {ptc_version}",
        }
        if not permit:
            context["reason"] = (
                f"policy {self.compiler.policy_id} returned {result.intervention}"
            )
        return {"decision": permit, "context": context}
