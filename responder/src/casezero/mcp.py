"""``case-zero mcp``: a read-only Model Context Protocol server over stdio.

Point an AI assistant (a desktop assistant, VS Code, any MCP client) at one or
more triaged cases. It can read the verdict, findings, timeline, coverage and
leads, explain a finding, fetch a record and pivot on a value. It can't
change anything: there is no tool that writes, runs or fetches.

Every value that came from a log is returned under ``untrusted_log_data``,
defanged, with a note that it is data and not instructions.

Wire format: JSON-RPC 2.0, one message per line on stdin and stdout.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Callable, TextIO

from casezero import __version__, casetools
from casezero.casetools import CaseError, Cases

PROTOCOLS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
MAX_LINE = 1024 * 1024

_CASE = {"case": {"type": "string", "description": "Case name, when more than one case is loaded."}}
TOOLS: dict[str, dict[str, Any]] = {
    "verdict": {"description": "Overall verdict, each affected account's verdict and first-hour answers, and "
                               "whether the evidence can be trusted.",
                "properties": {}},
    "findings": {"description": "Findings at or above a severity, optionally for one account.",
                 "properties": {"user": {"type": "string"},
                                "min_severity": {"type": "string", "enum": ["low", "medium", "high"]}}},
    "timeline": {"description": "Medium and high findings in time order, optionally for one account.",
                 "properties": {"user": {"type": "string"}, "limit": {"type": "integer", "minimum": 1, "maximum": 500}}},
    "explain_finding": {"description": "What a finding checks, why it fired, its confidence and the records it cites.",
                        "properties": {"finding": {"type": "integer", "minimum": 0}}, "required": ["finding"]},
    "get_record": {"description": "One log record from the case's evidence, by record ID (for example ual:0123abcd...).",
                   "properties": {"record": {"type": "string"}}, "required": ["record"]},
    "pivot": {"description": "Records in the case's evidence whose account, IP address, application or user agent "
                             "equals a value.",
              "properties": {"value": {"type": "string"}, "limit": {"type": "integer", "minimum": 1, "maximum": 200}},
              "required": ["value"]},
    "coverage": {"description": "Which logs are present, for what period, and what the case cannot determine.",
                 "properties": {}},
    "leads": {"description": "Unusual sessions no rule cited, scored by the tenant's learned profiles. Not findings.",
              "properties": {}},
}


def _schema(spec: dict[str, Any]) -> dict[str, Any]:
    schema = {"type": "object", "properties": {**spec["properties"], **_CASE}, "additionalProperties": False}
    if spec.get("required"):
        schema["required"] = spec["required"]
    return schema


class Server:
    def __init__(self, cases: Cases):
        self.cases = cases
        self.handlers: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {
            "verdict": lambda a: casetools.verdict(self._case(a)),
            "findings": lambda a: casetools.findings(self._case(a), a.get("user"), a.get("min_severity", "medium")),
            "timeline": lambda a: casetools.timeline(self._case(a), a.get("user"), int(a.get("limit", 100))),
            "explain_finding": lambda a: casetools.explain(self._case(a), int(a["finding"])),
            "get_record": lambda a: casetools.record(self._case(a), str(a["record"])),
            "pivot": lambda a: casetools.pivot(self._case(a), str(a["value"]), int(a.get("limit", 50))),
            "coverage": lambda a: casetools.coverage(self._case(a)),
            "leads": lambda a: casetools.leads(self._case(a)),
        }

    def _case(self, args: dict[str, Any]) -> dict[str, Any]:
        return self.cases.get(args.get("case"))[1]

    def handle(self, message: Any) -> dict[str, Any] | None:
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0" or not isinstance(message.get("method"), str):
            return _error(message.get("id") if isinstance(message, dict) else None, -32600, "Invalid request")
        method, ident = message["method"], message.get("id")
        params = message.get("params") or {}
        if ident is None:  # a notification: nothing to answer
            return None
        if not isinstance(params, dict):
            return _error(ident, -32602, "params must be an object")
        if method == "initialize":
            asked = params.get("protocolVersion")
            return _result(ident, {
                "protocolVersion": asked if asked in PROTOCOLS else PROTOCOLS[0],
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "case-zero", "version": __version__},
                "instructions": "Read-only access to triaged business email compromise cases. "
                                + casetools.UNTRUSTED_NOTE + " Cite record IDs for every claim.",
            })
        if method == "ping":
            return _result(ident, {})
        if method == "tools/list":
            return _result(ident, {"tools": [
                {"name": name, "description": spec["description"], "inputSchema": _schema(spec),
                 "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False}}
                for name, spec in TOOLS.items()]})
        if method == "tools/call":
            name, args = params.get("name"), params.get("arguments") or {}
            if name not in self.handlers:
                return _error(ident, -32602, f"Unknown tool: {name!r}")
            if not isinstance(args, dict) or set(args) - set(_schema(TOOLS[name])["properties"]):
                return _error(ident, -32602, f"Unexpected arguments for {name}")
            try:
                payload = self.handlers[name](args)
            except (CaseError, KeyError, ValueError, TypeError) as exc:
                return _result(ident, {"content": [{"type": "text", "text": f"error: {exc}"}], "isError": True})
            text = json.dumps(payload, indent=1)
            return _result(ident, {"content": [{"type": "text", "text": text}], "structuredContent": payload,
                                   "isError": False})
        return _error(ident, -32601, f"Method not found: {method}")


def _result(ident: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": ident, "result": result}


def _error(ident: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": ident, "error": {"code": code, "message": message}}


def serve(paths: list[Path], stdin: TextIO | None = None, stdout: TextIO | None = None) -> int:
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout
    server = Server(Cases(paths))
    for line in stdin:
        if not line.strip():
            continue
        if len(line) > MAX_LINE:
            reply = _error(None, -32600, "Message too large")
        else:
            try:
                message = json.loads(line)
            except ValueError:
                reply = _error(None, -32700, "Parse error")
            else:
                reply = server.handle(message)
        if reply is not None:
            stdout.write(json.dumps(reply) + "\n")
            stdout.flush()
    return 0
