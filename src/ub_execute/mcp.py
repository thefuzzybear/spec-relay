"""MCP STDIO transport using newline-delimited JSON-RPC."""

import json
import sys

from . import __version__
from .tools import call, catalog

PROTOCOLS = {"2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"}


class RPCError(ValueError):
    def __init__(self, code, message):
        self.code = code
        super().__init__(message)


def _initialize(params, workflow_v2_defaults=False):
    version = params.get("protocolVersion")
    result = {"protocolVersion": version if version in PROTOCOLS else "2025-11-25",
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": "ub-execute", "version": __version__},
            "instructions": "Execute reviewed specs through durable task and evidence tools. Codex owns native sub-agents. Read task_context before edits. Use check_start and job_status for checks. Acceptance requires current evidence and independent review. MCP does not create a Goal or grant permissions."}
    if workflow_v2_defaults:
        result["serverInfo"]["name"] = "spec-relay-v2"
        result["instructions"] = (
            "Use workflow_v2_prepare before dispatch. Local embedding context and safeguards are required by default. "
            "Resolve blocking_needs before implementation. Use workflow_v2_adopt to upgrade an existing journal without resetting its history or budgets. "
            "Use the effective workflow for checks and proof. Keep the base workflow for journal transitions. "
            "Use Luna for context, implementation, and five independent reviews. Use Terra after checks and those reviews pass. "
            "Use the Spec Relay v2 CLI when this connection needs a refresh. Do not start the legacy UB lifecycle. "
            "Local embeddings remain unqualified discovery aids. This server does not grant permissions or create a Goal.")
    return result


def _tool_call(runtime, params):
    try:
        value = call(runtime, params.get("name"), params.get("arguments", {}))
        return {"content": [{"type": "text", "text": json.dumps(value, ensure_ascii=False)}],
                "structuredContent": value, "isError": False}
    except Exception as exc:
        return {"content": [{"type": "text", "text": str(exc)}], "isError": True}


def _validate(request):
    if not isinstance(request, dict):
        raise RPCError(-32600, "Invalid JSON-RPC request.")
    if request.get("jsonrpc") != "2.0" or not isinstance(request.get("method"), str):
        raise RPCError(-32600, "Invalid JSON-RPC request.")
    if not isinstance(request.get("params", {}), dict):
        raise RPCError(-32602, "Invalid request parameters.")


def _dispatch(runtime, request, state):
    method, params = request["method"], request.get("params", {})
    if method == "initialize":
        state["initialized"] = True
        return _initialize(params, state.get("workflow_v2_defaults", False))
    if method == "ping":
        return {}
    if not state["initialized"]:
        raise RPCError(-32000, "Initialize the MCP connection first.")
    if method == "tools/list":
        return {"tools": catalog()}
    if method == "tools/call":
        return _tool_call(runtime, params)
    raise RPCError(-32601, "Unknown MCP method.")


def _response(runtime, line, state):
    request = None
    try:
        request = json.loads(line)
        _validate(request)
        if _is_native_amendment_call(request):
            from .workflow_v2.contracts import WorkflowError, strict_loads
            try:
                strict_loads(line)
            except WorkflowError as exc:
                raise RPCError(-32700, str(exc)) from None
        if "id" not in request:
            return None
        return {"jsonrpc": "2.0", "id": request["id"], "result": _dispatch(runtime, request, state)}
    except json.JSONDecodeError as exc:
        error = {"code": -32700, "message": str(exc)}
    except RPCError as exc:
        error = {"code": exc.code, "message": str(exc)}
    request_id = request.get("id") if isinstance(request, dict) else None
    return {"jsonrpc": "2.0", "id": request_id, "error": error}


def _is_native_amendment_call(request):
    """Return true only for the two calls that need strict JSON validation."""
    if not isinstance(request, dict) or request.get("method") != "tools/call":
        return False
    params = request.get("params")
    return (isinstance(params, dict) and
            params.get("name") in {"workflow_v2_native_amendment_prepare",
                                   "workflow_v2_native_amendment_adopt"})


def serve(runtime, source=None, sink=None, *, workflow_v2_defaults=False):
    source, sink = source or sys.stdin, sink or sys.stdout
    state = {"initialized": False, "workflow_v2_defaults": workflow_v2_defaults}
    for line in source:
        response = _response(runtime, line, state)
        if response is not None:
            sink.write(json.dumps(response, ensure_ascii=False) + "\n")
            sink.flush()
