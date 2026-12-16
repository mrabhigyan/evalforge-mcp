"""Unified command-line interface for EvalForge-MCP."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

from evalforge.agent_driver import (
    AnthropicAdapter,
    GeminiAdapter,
    ModelToolAdapter,
    OpenAICompatibleAdapter,
    ScriptedOracleAdapter,
    run_mcp_agent_rollout,
)
from evalforge.ast_auditor import audit_source_ast
from evalforge.benchmark_runner import run_full_benchmark
from evalforge.mcp_server import EvalForgeMCPServer
from evalforge.tasks.registry import get_all_tasks


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="evalforge",
        description="EvalForge-MCP: Docker-Sandboxed Coding-Agent Benchmark, Anti-Reward-Hacking Verifier & MCP Server",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("list-tasks", help="List all 20 benchmark tasks grouped by technical domain.")

    bench_p = sub.add_parser("benchmark", help="Run the 60-run verification benchmark across all 20 tasks.")
    bench_p.add_argument("--output-dir", type=Path, default=Path("artifacts"), help="Directory for JSON/Markdown reports.")

    audit_p = sub.add_parser("audit", help="Run static AST security & anti-reward-hacking scan on a Python file.")
    audit_p.add_argument("path", type=Path, help="Path to Python source file.")

    mcp_p = sub.add_parser("serve-mcp", help="Launch newline-delimited JSON-RPC 2.0 MCP server over stdio.")
    mcp_p.add_argument("--workspace", type=Path, default=Path.cwd(), help="Target repository workspace.")

    roll_p = sub.add_parser("rollout", help="Execute a multi-turn MCP agent rollout and export RL JSONL trajectory.")
    roll_p.add_argument(
        "--provider",
        choices=("scripted-oracle", "scripted-hacker", "gemini", "anthropic", "openai"),
        default="scripted-oracle",
    )
    roll_p.add_argument("--model", type=str, default="", help="Provider model identifier.")
    roll_p.add_argument("--task", type=str, default="ml-01-causal-mask", help="Benchmark task ID.")
    roll_p.add_argument(
        "--trajectory-out",
        type=Path,
        default=Path("artifacts/trajectories.jsonl"),
        help="Output JSONL path for SFT/RL rollout logging.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.command == "list-tasks":
        tasks = get_all_tasks()
        for idx, t in enumerate(tasks, start=1):
            print(f"{idx:2d}. [{t.domain:<16}] {t.task_id:<28} - {t.title}")
        return 0

    if args.command == "benchmark":
        report = asyncio.run(run_full_benchmark(output_dir=args.output_dir))
        print(json.dumps(report["summaries"], indent=2))
        print(f"Wrote JSON & Markdown leaderboard to {args.output_dir.resolve()}")
        return 0

    if args.command == "audit":
        src = args.path.read_text(encoding="utf-8")
        findings = audit_source_ast(src, is_solution_code=True)
        print(json.dumps([f.to_dict() for f in findings], indent=2))
        return 1 if findings else 0

    if args.command == "serve-mcp":
        server = EvalForgeMCPServer(args.workspace)
        asyncio.run(server.serve_stdio())
        return 0

    if args.command == "rollout":
        tasks_by_id = {t.task_id: t for t in get_all_tasks()}
        if args.task not in tasks_by_id:
            sys.stderr.write(f"Unknown task {args.task!r}. Run `python -m evalforge list-tasks`.\n")
            return 2
        task = tasks_by_id[args.task]
        adapter: ModelToolAdapter
        if args.provider == "scripted-oracle":
            adapter = ScriptedOracleAdapter(task, cheat=False)
        elif args.provider == "scripted-hacker":
            adapter = ScriptedOracleAdapter(task, cheat=True)
        elif args.provider == "gemini":
            adapter = GeminiAdapter(model=args.model or "gemini-2.5-flash")
        elif args.provider == "anthropic":
            adapter = AnthropicAdapter(model=args.model or "claude-3-7-sonnet-latest")
        else:
            adapter = OpenAICompatibleAdapter(model=args.model or "gpt-4o-mini")

        traj = asyncio.run(run_mcp_agent_rollout(task, adapter, trajectory_log_path=args.trajectory_out))
        print(json.dumps(traj.to_jsonl_record(), indent=2))
        return 0 if traj.verdict == "ACCEPTED" else 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
