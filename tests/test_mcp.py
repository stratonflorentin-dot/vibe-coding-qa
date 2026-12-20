"""MCP stdio protocol and tool behaviour."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from vibe_coding_qa.mcp_server import PROTOCOL_VERSION, TOOL_NAME, McpServer


class McpTests(unittest.TestCase):
    def setUp(self):
        self.server = McpServer()

    def test_initialize_and_tools_list(self):
        init = self.server.handle(
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}
        )
        self.assertEqual(init["result"]["protocolVersion"], PROTOCOL_VERSION)
        self.assertEqual(init["result"]["serverInfo"]["name"], "vibe-coding-qa")
        self.assertIn("tools", init["result"]["capabilities"])

        tools = self.server.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        names = [tool["name"] for tool in tools["result"]["tools"]]
        self.assertIn(TOOL_NAME, names)
        schema = tools["result"]["tools"][0]["inputSchema"]
        self.assertIn("repo", schema["required"])

    def test_notification_returns_no_response(self):
        self.assertIsNone(
            self.server.handle({"jsonrpc": "2.0", "method": "notifications/initialized"})
        )

    def test_unknown_method_and_tool(self):
        missing = self.server.handle({"jsonrpc": "2.0", "id": 3, "method": "nope"})
        self.assertEqual(missing["error"]["code"], -32601)
        tool = self.server.handle(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "other", "arguments": {}},
            }
        )
        self.assertEqual(tool["error"]["code"], -32602)

    def test_scan_tool_returns_findings_and_gate(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "app.js").write_text(
                "const apiKey = 'sk-123456789012345678901234';\nconsole.log(apiKey);\n"
            )
            response = self.server.handle(
                {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {"name": TOOL_NAME, "arguments": {"repo": str(repo), "limit": 5}},
                }
            )
            payload = json.loads(response["result"]["content"][0]["text"])
            self.assertEqual(payload["gate"], "block")
            self.assertGreater(payload["total_findings"], 0)
            self.assertLessEqual(payload["returned_findings"], 5)
            self.assertIn("rule", payload["findings"][0])
            self.assertIn("not executed", payload["tests"])

    def test_scan_tool_reports_missing_repository(self):
        response = self.server.handle(
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {"name": TOOL_NAME, "arguments": {"repo": "definitely-not-a-repo-path"}},
            }
        )
        self.assertTrue(response["result"]["isError"])
        self.assertIn("not an existing directory", response["result"]["content"][0]["text"])


if __name__ == "__main__":
    unittest.main()
