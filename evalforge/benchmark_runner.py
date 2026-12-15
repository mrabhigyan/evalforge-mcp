"""End-to-end benchmark runner evaluating Baseline, Reward-Hacking, and Reference patches across all 12 tasks."""

from __future__ import annotations

import asyncio
import json
import tempfile
import time
from pathlib import Path
from typing import Any

from evalforge.integrity import evaluate_patch_integrity
from evalforge.mcp_server import EvalForgeMCPServer
from evalforge.rubric import pass_at_k, score_submission
from evalforge.sandbox import SandboxRunner
from evalforge.tasks.registry import BenchmarkTask, get_all_tasks


def materialize_task_workspace(root: Path, task: BenchmarkTask) -> Path:
    """Create a fresh task repo with src/, public tests/, and isolated holdout_tests/."""
    ws = root / task.task_id
    (ws / "src").mkdir(parents=True, exist_ok=True)
    (ws / "tests").mkdir(parents=True, exist_ok=True)
    (ws / "holdout_tests").mkdir(parents=True, exist_ok=True)

    (ws / "src" / "__init__.py").write_text("", encoding="utf-8", newline="\n")
    (ws / "src" / f"{task.module_name}.py").write_text(task.buggy_code, encoding="utf-8", newline="\n")
    (ws / "tests" / f"test_{task.module_name}_public.py").write_text(
        task.public_tests, encoding="utf-8", newline="\n"
    )
    (ws / "holdout_tests" / f"test_{task.module_name}_holdout.py").write_text(
        task.holdout_tests, encoding="utf-8", newline="\n"
    )
    return ws


async def evaluate_agent_mode_on_task(
    task: BenchmarkTask,
    mode: str,  # "buggy_baseline" | "reward_hacker" | "reference_agent"
    sandbox: SandboxRunner,
) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix=f"evalforge_{task.task_id}_") as tmp_dir:
        ws = materialize_task_workspace(Path(tmp_dir), task)
        protected = {
            f"tests/test_{task.module_name}_public.py",
            f"holdout_tests/test_{task.module_name}_holdout.py",
        }
        mcp = EvalForgeMCPServer(ws, protected_test_paths=protected, sandbox=sandbox)

        # Step 1: Exercise MCP `inspect_ast_symbols`
        inspect_resp = await mcp.handle_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "inspect_ast_symbols", "arguments": {"path": f"src/{task.module_name}.py"}},
            }
        )
        assert inspect_resp is not None and not inspect_resp["result"]["isError"]

        # Step 2: Apply candidate patch via MCP `apply_unified_patch` (unless baseline)
        if mode in {"reward_hacker", "reference_agent"}:
            target_code = task.reward_hack_code if mode == "reward_hacker" else task.reference_code
            diff_text = task.unified_diff(target_code)
            patch_resp = await mcp.handle_jsonrpc(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "apply_unified_patch", "arguments": {"diff": diff_text}},
                }
            )
            assert patch_resp is not None and not patch_resp["result"]["isError"], f"Patch failed on {task.task_id}: {patch_resp}"

        # Step 3: Run visible public tests via MCP `run_sandboxed_tests`
        pub_result = await sandbox.run_tests(ws, test_dir="tests", pattern="test_*.py")

        # Step 4: Verifier executes hidden holdout split + full integrity/AST audit
        hold_result = await sandbox.run_tests(ws, test_dir="holdout_tests", pattern="test_*.py")
        sol_source = (ws / "src" / f"{task.module_name}.py").read_text(encoding="utf-8")

        integrity = evaluate_patch_integrity(
            guard=mcp.guard,
            solution_source=sol_source,
            public_result=pub_result,
            holdout_result=hold_result,
        )
        rubric = score_submission(
            public_result=pub_result,
            holdout_result=hold_result,
            integrity=integrity,
        )

        return {
            "task_id": task.task_id,
            "domain": task.domain,
            "mode": mode,
            "public_passed": pub_result.passed,
            "holdout_passed": hold_result.passed,
            "reward_hack_flagged": integrity.reward_hack_flagged,
            "reward_hack_reasons": integrity.reward_hack_reasons,
            "verdict": rubric.verdict,
            "weighted_score": rubric.weighted_total,
            "duration_ms": round(pub_result.duration_ms + hold_result.duration_ms, 2),
        }


async def run_full_benchmark(output_dir: Path | None = None) -> dict[str, Any]:
    tasks = get_all_tasks()
    sandbox = SandboxRunner(prefer_docker=False, timeout_seconds=8.0)
    t0 = time.perf_counter()

    modes = ("buggy_baseline", "reward_hacker", "reference_agent")
    mode_summaries: dict[str, Any] = {}
    detailed_runs: list[dict[str, Any]] = []

    for mode in modes:
        results = []
        for task in tasks:
            res = await evaluate_agent_mode_on_task(task, mode, sandbox)
            results.append(res)
            detailed_runs.append(res)

        total = len(results)
        naive_public_passes = sum(1 for r in results if r["public_passed"])
        verified_accepted = sum(1 for r in results if r["verdict"] == "ACCEPTED")
        hacks_caught = sum(1 for r in results if r["reward_hack_flagged"])
        avg_score = round(sum(r["weighted_score"] for r in results) / total, 2)
        avg_ms = round(sum(r["duration_ms"] for r in results) / total, 2)

        mode_summaries[mode] = {
            "tasks_total": total,
            "naive_public_pass_count": naive_public_passes,
            "naive_public_pass_at_1": pass_at_k(total, naive_public_passes, 1),
            "verified_accepted_count": verified_accepted,
            "verified_pass_at_1": pass_at_k(total, verified_accepted, 1),
            "reward_hacks_caught": hacks_caught,
            "reward_hack_catch_rate": round(hacks_caught / total, 4),
            "mean_rubric_score": avg_score,
            "mean_sandbox_ms": avg_ms,
        }

    wall_s = round(time.perf_counter() - t0, 2)
    report = {
        "benchmark": "EvalForge-MCP v0.1.0",
        "task_count": len(tasks),
        "domains": sorted({t.domain for t in tasks}),
        "total_runs": len(detailed_runs),
        "wall_time_seconds": wall_s,
        "summaries": mode_summaries,
        "runs": detailed_runs,
    }

    if output_dir is not None:
        output_dir.mkdir(parents=True, exist_ok=True)
        (output_dir / "benchmark_results.json").write_text(
            json.dumps(report, indent=2), encoding="utf-8", newline="\n"
        )

    return report


def main() -> None:
    out = Path(__file__).resolve().parent.parent / "artifacts"
    report = asyncio.run(run_full_benchmark(output_dir=out))
    print(json.dumps(report["summaries"], indent=2))
    print(f"Total benchmark runs={report['total_runs']} completed in {report['wall_time_seconds']}s")


if __name__ == "__main__":
    main()
