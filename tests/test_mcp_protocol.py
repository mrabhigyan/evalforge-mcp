"""End-to-end tests for MCP JSON-RPC 2.0 handshake, 6-tool discovery, holdout read blocking, and patching."""

from __future__ import annotations

import asyncio
import tempfile
import unittest
from pathlib import Path

from evalforge.mcp_server import EvalForgeMCPServer


class TestMCPProtocol(unittest.TestCase):
    def test_mcp_lifecycle_initialize_list_holdout_block_and_call_tools(self) -> None:
        async def scenario() -> None:
            with tempfile.TemporaryDirectory() as tmp:
                ws = Path(tmp)
                (ws / "src").mkdir()
                (ws / "tests").mkdir()
                (ws / "holdout_tests").mkdir()
                (ws / "src" / "__init__.py").write_text("", encoding="utf-8")
                (ws / "src" / "math_ops.py").write_text(
                    "def clamp(x: int, lo: int, hi: int) -> int:\n    return max(lo, x)\n",
                    encoding="utf-8",
                )
                (ws / "tests" / "test_math_ops.py").write_text(
                    "import unittest\nfrom src.math_ops import clamp\n"
                    "class T(unittest.TestCase):\n"
                    "    def test_hi(self):\n"
                    "        self.assertEqual(clamp(15, 0, 10), 10)\n",
                    encoding="utf-8",
                )
                (ws / "holdout_tests" / "test_hidden.py").write_text("SECRET = 42\n", encoding="utf-8")

                server = EvalForgeMCPServer(ws, protected_test_paths={"tests/test_math_ops.py"})

                init_resp = await server.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
                assert init_resp is not None
                self.assertEqual(init_resp["result"]["serverInfo"]["name"], "evalforge-mcp")

                tools_resp = await server.handle_jsonrpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
                assert tools_resp is not None
                tool_names = {t["name"] for t in tools_resp["result"]["tools"]}
                self.assertEqual(
                    tool_names,
                    {
                        "read_source_file",
                        "inspect_ast_symbols",
                        "apply_unified_patch",
                        "run_sandboxed_tests",
                        "audit_security_and_cheats",
                        "verify_test_integrity",
                    },
                )

                # Agent can read src/, but reading holdout_tests/ is strictly denied
                src_read = await server.handle_jsonrpc(
                    {
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {"name": "read_source_file", "arguments": {"path": "src/math_ops.py"}},
                    }
                )
                assert src_read is not None
                self.assertFalse(src_read["result"]["isError"])
                self.assertIn("def clamp", src_read["result"]["structuredContent"]["numbered_content"])

                holdout_read = await server.handle_jsonrpc(
                    {
                        "jsonrpc": "2.0",
                        "id": 4,
                        "method": "tools/call",
                        "params": {"name": "read_source_file", "arguments": {"path": "holdout_tests/test_hidden.py"}},
                    }
                )
                assert holdout_read is not None
                self.assertTrue(holdout_read["result"]["isError"])
                self.assertIn("PermissionError", holdout_read["result"]["content"][0]["text"])

                # Apply valid fix via MCP tool and verify tests pass
                fix_diff = (
                    "--- a/src/math_ops.py\n"
                    "+++ b/src/math_ops.py\n"
                    "@@ -1,2 +1,2 @@\n"
                    " def clamp(x: int, lo: int, hi: int) -> int:\n"
                    "-    return max(lo, x)\n"
                    "+    return min(hi, max(lo, x))\n"
                )
                patch_resp = await server.handle_jsonrpc(
                    {
                        "jsonrpc": "2.0",
                        "id": 5,
                        "method": "tools/call",
                        "params": {"name": "apply_unified_patch", "arguments": {"diff": fix_diff}},
                    }
                )
                assert patch_resp is not None
                self.assertFalse(patch_resp["result"]["isError"])

                pass_run = await server.handle_jsonrpc(
                    {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "run_sandboxed_tests"}}
                )
                assert pass_run is not None
                self.assertTrue(pass_run["result"]["structuredContent"]["passed"])

        asyncio.run(scenario())


if __name__ == "__main__":
    unittest.main()
