# MCP server for coding agents

`vcqa-mcp` exposes the deterministic static scanner to MCP-compatible coding agents
(Claude Code, Cursor, Copilot, and others) over stdio.

The server offers one read-only tool, `vcqa_scan`, which takes a local repository path and returns
the release gate, score, module statuses and findings with file/line locations. It **never** clones
repositories, executes project code, applies patches, or calls an AI provider; test execution and
remediation remain explicit CLI/dashboard actions.

## Configure

Install the package (or run from source) and register the server:

```json
{
  "mcpServers": {
    "vibe-coding-qa": {
      "command": "vcqa-mcp"
    }
  }
}
```

From a source checkout:

```bash
python -m vibe_coding_qa.mcp_server
```

Example prompt to an agent:

> Scan this repository with `vcqa_scan`, fix only critical and high findings, and re-run the scan
> until the release gate is no longer blocked.

## Protocol notes

- JSON-RPC 2.0 over newline-delimited stdio; protocol version `2024-11-05`.
- Supported MCP methods: `initialize`, `ping`, `tools/list`, `tools/call`, notifications.
- Optional tool arguments: `minimum_score` (0–100) and `limit` (1–500 findings).
