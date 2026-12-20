"""Minimal MCP (Model Context Protocol) stdio server for coding agents.

Exposes one read-only tool, ``vcqa_scan``, which runs the deterministic static
scanners on a local repository and returns the release decision and findings.
It never clones repositories, executes project code, applies fixes or calls an
AI provider.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Callable

from . import __version__
from .engine import run_scan
from .gates import assess, release_decision

PROTOCOL_VERSION = "2024-11-05"
TOOL_NAME = "vcqa_scan"

TOOLS = [
    {
        "name": TOOL_NAME,
        "description": (
            "Run Vibe Coding QA's deterministic static scans on a local repository and return "
            "the release gate, score and file-and-line findings. Does not execute project code "
            "or call AI."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo": {"type": "string", "description": "Path to an existing local repository."},
                "minimum_score": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": 100,
                    "description": "Optional release-gate minimum score (default 60).",
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 500,
                    "description": "Maximum findings to return (default 50).",
                },
            },
            "required": ["repo"],
        },
    }
]


def _scan(repo: str, minimum_score: int | None, limit: int) -> dict[str, Any]:
    path = Path(repo).expanduser()
    if not path.is_dir():
        raise ValueError(f"Repository path is not an existing directory: {repo}")
    result = run_scan(path, metadata=True, minimum_score=minimum_score)
    assess(result, minimum_score=minimum_score)
    all_findings = result.findings
    findings = [
        {
            "rule": str(finding.rule),
            "module": str(finding.module),
            "severity": str(getattr(finding.severity, "value", finding.severity)),
            "file": str(finding.file),
            "line": int(finding.line or 0),
            "message": str(finding.message),
            "suggestion": str(finding.suggestion),
            "confidence": str(finding.confidence),
            "fixable": bool(finding.fixable),
        }
        for finding in all_findings[:limit]
    ]
    return {
        "gate": result.gate,
        "decision": release_decision(result),
        "overall_score": result.overall_score,
        "critical_count": result.critical_count,
        "high_count": result.high_count,
        "total_findings": len(all_findings),
        "returned_findings": len(findings),
        "modules": [
            {"module": m.module, "score": m.score, "status": m.status.value}
            for m in result.modules
        ],
        "findings": findings,
        "tests": "not executed by this tool (static scan only)",
    }


def _error(request_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}


class McpServer:
    def __init__(self, scan_fn: Callable[[str, int | None, int], dict[str, Any]] | None = None):
        self._scan = scan_fn or _scan

    def handle(self, message: Any) -> dict[str, Any] | None:
        if not isinstance(message, dict):
            return _error(None, -32600, "Invalid Request")
        request_id = message.get("id")
        method = message.get("method")
        if request_id is None and isinstance(method, str) and method.startswith("notifications/"):
            return None
        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": request_id,
                "result": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "vibe-coding-qa", "version": __version__},
                },
            }
        if method == "ping":
            return {"jsonrpc": "2.0", "id": request_id, "result": {}}
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": request_id, "result": {"tools": TOOLS}}
        if method == "tools/call":
            params = message.get("params") or {}
            name = params.get("name")
            if name != TOOL_NAME:
                return _error(request_id, -32602, f"Unknown tool: {name}")
            arguments = params.get("arguments") or {}
            repo = arguments.get("repo")
            if not isinstance(repo, str) or not repo:
                return _error(request_id, -32602, "Argument 'repo' must be a non-empty string.")
            try:
                minimum_score = arguments.get("minimum_score")
                if minimum_score is not None:
                    minimum_score = max(0, min(100, int(minimum_score)))
                limit = max(1, min(500, int(arguments.get("limit", 50))))
                payload = self._scan(repo, minimum_score, limit)
            except Exception as exc:  # noqa: BLE001 - tool errors are returned to the client
                return {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "result": {
                        "isError": True,
                        "content": [{"type": "text", "text": f"Scan failed: {exc}"}],
                    },
                }
            return {
                "jsonrpc": "2.0",
                "id": request_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(payload, indent=2)}]
                },
            }
        return _error(request_id, -32601, f"Method not found: {method}")


def main() -> int:
    server = McpServer()
    for raw in sys.stdin:
        line = raw.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            response: dict[str, Any] | None = _error(None, -32700, "Parse error")
        else:
            response = server.handle(message)
        if response is not None:
            sys.stdout.write(json.dumps(response) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
