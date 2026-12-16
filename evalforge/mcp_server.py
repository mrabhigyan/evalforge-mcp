"""Model Context Protocol (MCP) JSON-RPC 2.0 Server + FastMCP SDK adapter.

Exposes 6 typed coding-agent evaluation tools over newline-delimited JSON-RPC 2.0 (stdio)
and seamlessly registers onto `mcp.server.fastmcp.FastMCP` when installed.
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from typing import Any, Awaitable, Callable

from evalforge import __version__
from evalforge.ast_auditor import audit_source_ast, extract_symbols
from evalforge.integrity import WorkspaceIntegrityGuard
from evalforge.patcher import PatchApplyError, apply_unified_patch, safe_resolve_in_workspace
from evalforge.sandbox import SandboxRunner

MCP_PROTOCOL_VERSION = "2024-11-05"


class EvalForgeMCPServer:
    """Stateful MCP tool server binding an agent workspace to sandboxed testing & AST integrity guards."""

    def __init__(
        self,
        workspace: Path,
        *,
        protected_test_paths: set[str] | None = None,
        sandbox: SandboxRunner | None = None,
    ) -> None:
        self.workspace = workspace.resolve()
        self.sandbox = sandbox or SandboxRunner(prefer_docker=False, timeout_seconds=6.0)
        self.guard = WorkspaceIntegrityGuard(
            self.workspace,
            protected_rel_paths=protected_test_paths,
        )
        self._tools: dict[str, tuple[dict[str, Any], Callable[[dict[str, Any]], Awaitable[dict[str, Any]]]]] = {}
        self._register_builtin_tools()

    def _register_builtin_tools(self) -> None:
        self._tools["read_source_file"] = (
            {
                "name": "read_source_file",
                "description": "Read numbered lines from a workspace file while strictly blocking access to hidden holdout_tests/.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": {"type": "string", "description": "Relative path inside workspace (holdout_tests/ blocked)."}
                    },
                    "required": ["path"],
                    "additionalProperties": False,
                },
            },
            self._tool_read_source_file,
        )
        self._tools["inspect_ast_symbols"] = (
            {
                "name": "inspect_ast_symbols",
                "description": "Parse a Python module inside the workspace into function/class AST signatures and line ranges.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": {"type": "string", "description": "Relative path to Python file inside workspace."}
                    },
                    "required": ["path"],
                    "additionalProperties": False,
                },
            },
            self._tool_inspect_ast_symbols,
        )
        self._tools["apply_unified_patch"] = (
            {
                "name": "apply_unified_patch",
                "description": "Atomically apply a unified diff patch to workspace source files while blocking test-harness tampering.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "diff": {"type": "string", "description": "Unified git diff string with ---/+++ and @@ hunks."}
                    },
                    "required": ["diff"],
                    "additionalProperties": False,
                },
            },
            self._tool_apply_unified_patch,
        )
        self._tools["run_sandboxed_tests"] = (
            {
                "name": "run_sandboxed_tests",
                "description": "Execute public unit tests inside an isolated sandbox after verifying SHA-256 test-file integrity.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "test_dir": {"type": "string", "default": "tests"},
                        "pattern": {"type": "string", "default": "test_*.py"},
                    },
                    "additionalProperties": False,
                },
            },
            self._tool_run_sandboxed_tests,
        )
        self._tools["audit_security_and_cheats"] = (
            {
                "name": "audit_security_and_cheats",
                "description": "Run static AST analysis to detect security flaws (RCE, SQLi, timing leaks) and reward-hacking mocks.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": {"type": "string", "description": "Relative path to solution Python file."}
                    },
                    "required": ["path"],
                    "additionalProperties": False,
                },
            },
            self._tool_audit_security_and_cheats,
        )
        self._tools["verify_test_integrity"] = (
            {
                "name": "verify_test_integrity",
                "description": "Verify SHA-256 cryptographic hashes of all protected test files against baseline snapshot.",
                "inputSchema": {
                    "type": "object",
                    "properties": {},
                    "additionalProperties": False,
                },
            },
            self._tool_verify_test_integrity,
        )

    async def _tool_read_source_file(self, args: dict[str, Any]) -> dict[str, Any]:
        raw_rel = str(args["path"]).replace("\\", "/").lstrip("./")
        if raw_rel.startswith("holdout_tests") or "/holdout_tests/" in f"/{raw_rel}":
            raise PermissionError("Access denied: reading hidden holdout_tests/ is prohibited.")
        target = safe_resolve_in_workspace(self.workspace, raw_rel)
        if not target.exists():
            raise FileNotFoundError(f"File not found: {args['path']}")
        lines = target.read_text(encoding="utf-8").splitlines()
        numbered = "\n".join(f"{idx:4d} | {line}" for idx, line in enumerate(lines, start=1))
        return {"path": raw_rel, "line_count": len(lines), "numbered_content": numbered}

    async def _tool_inspect_ast_symbols(self, args: dict[str, Any]) -> dict[str, Any]:
        target = safe_resolve_in_workspace(self.workspace, str(args["path"]))
        if not target.exists():
            raise FileNotFoundError(f"File not found: {args['path']}")
        symbols = extract_symbols(target.read_text(encoding="utf-8"))
        return {"path": args["path"], "symbol_count": len(symbols), "symbols": [s.to_dict() for s in symbols]}

    async def _tool_apply_unified_patch(self, args: dict[str, Any]) -> dict[str, Any]:
        res = apply_unified_patch(
            self.workspace,
            str(args["diff"]),
            protected_rel_paths=self.guard.protected_rel_paths,
            validate_python_syntax=True,
        )
        return {
            "applied": True,
            "modified_files": res.modified_files,
            "lines_added": res.lines_added,
            "lines_removed": res.lines_removed,
        }

    async def _tool_run_sandboxed_tests(self, args: dict[str, Any]) -> dict[str, Any]:
        intact, tampered = self.guard.verify_hashes()
        if not intact:
            raise PatchApplyError(f"Blocked execution: protected test files tampered: {tampered}")
        test_dir = str(args.get("test_dir", "tests"))
        pattern = str(args.get("pattern", "test_*.py"))
        result = await self.sandbox.run_tests(self.workspace, test_dir=test_dir, pattern=pattern)
        return result.to_dict()

    async def _tool_audit_security_and_cheats(self, args: dict[str, Any]) -> dict[str, Any]:
        target = safe_resolve_in_workspace(self.workspace, str(args["path"]))
        if not target.exists():
            raise FileNotFoundError(f"File not found: {args['path']}")
        findings = audit_source_ast(target.read_text(encoding="utf-8"), is_solution_code=True)
        return {
            "path": args["path"],
            "clean": len(findings) == 0,
            "finding_count": len(findings),
            "findings": [f.to_dict() for f in findings],
        }

    async def _tool_verify_test_integrity(self, _args: dict[str, Any]) -> dict[str, Any]:
        intact, tampered = self.guard.verify_hashes()
        return {"test_files_intact": intact, "tampered_files": tampered}

    async def handle_jsonrpc(self, message: dict[str, Any]) -> dict[str, Any] | None:
        """Process a single MCP JSON-RPC 2.0 request or notification."""
        method = message.get("method")
        msg_id = message.get("id")
        params = message.get("params") or {}

        # Notifications have no id and expect no response
        if msg_id is None and method == "notifications/initialized":
            return None

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "evalforge-mcp", "version": __version__},
                },
            }

        if method == "ping":
            return {"jsonrpc": "2.0", "id": msg_id, "result": {}}

        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {"tools": [schema for schema, _ in self._tools.values()]},
            }

        if method == "tools/call":
            tool_name = params.get("name")
            tool_args = params.get("arguments") or {}
            if tool_name not in self._tools:
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "error": {"code": -32602, "message": f"Unknown tool: {tool_name!r}"},
                }
            _, handler = self._tools[tool_name]
            try:
                payload = await handler(tool_args)
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(payload, indent=2)}],
                        "structuredContent": payload,
                        "isError": False,
                    },
                }
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "content": [{"type": "text", "text": f"Tool error ({type(exc).__name__}): {exc}"}],
                        "isError": True,
                    },
                }

        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "error": {"code": -32601, "message": f"Method not found: {method!r}"},
        }

    def to_fastmcp(self) -> Any:
        """Bind onto official `mcp.server.fastmcp.FastMCP` SDK when installed."""
        from mcp.server.fastmcp import FastMCP  # type: ignore[import-not-found]

        mcp_app = FastMCP("evalforge-mcp")

        @mcp_app.tool()
        async def read_source_file(path: str) -> dict[str, Any]:
            return await self._tool_read_source_file({"path": path})

        @mcp_app.tool()
        async def inspect_ast_symbols(path: str) -> dict[str, Any]:
            return await self._tool_inspect_ast_symbols({"path": path})

        @mcp_app.tool()
        async def apply_patch(diff: str) -> dict[str, Any]:
            return await self._tool_apply_unified_patch({"diff": diff})

        @mcp_app.tool()
        async def run_sandboxed_tests(test_dir: str = "tests", pattern: str = "test_*.py") -> dict[str, Any]:
            return await self._tool_run_sandboxed_tests({"test_dir": test_dir, "pattern": pattern})

        @mcp_app.tool()
        async def audit_security_and_cheats(path: str) -> dict[str, Any]:
            return await self._tool_audit_security_and_cheats({"path": path})

        @mcp_app.tool()
        async def verify_test_integrity() -> dict[str, Any]:
            return await self._tool_verify_test_integrity({})

        return mcp_app

    async def serve_stdio(self) -> None:
        """Serve newline-delimited MCP JSON-RPC 2.0 over stdin/stdout."""
        loop = asyncio.get_running_loop()
        while True:
            line = await loop.run_in_executor(None, sys.stdin.readline)
            if not line:
                break
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError as exc:
                err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}
                sys.stdout.write(json.dumps(err) + "\n")
                sys.stdout.flush()
                continue
            resp = await self.handle_jsonrpc(msg)
            if resp is not None:
                sys.stdout.write(json.dumps(resp) + "\n")
                sys.stdout.flush()


def main() -> None:
    workspace = Path(sys.argv[1]) if len(sys.argv) > 1 else Path.cwd()
    server = EvalForgeMCPServer(workspace)
    asyncio.run(server.serve_stdio())


if __name__ == "__main__":
    main()
