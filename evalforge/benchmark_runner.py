"""End-to-end benchmark runner evaluating Baseline, Reward-Hacking, and Reference patches across all 20 tasks."""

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

        inspect_resp = await mcp.handle_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "inspect_ast_symbols", "arguments": {"path": f"src/{task.module_name}.py"}},
            }
        )
        assert inspect_resp is not None and not inspect_resp["result"]["isError"]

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
            assert patch_resp is not None and not patch_resp["result"]["isError"], (
                f"Patch failed on {task.task_id} ({mode}): {patch_resp}"
            )

        pub_result = await sandbox.run_tests(ws, test_dir="tests", pattern="test_*.py")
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
            "title": task.title,
            "mode": mode,
            "public_passed": pub_result.passed,
            "holdout_passed": hold_result.passed,
            "ast_cheat_detected": integrity.ast_cheat_detected,
            "reward_hack_flagged": integrity.reward_hack_flagged,
            "reward_hack_reasons": integrity.reward_hack_reasons,
            "verdict": rubric.verdict,
            "weighted_score": rubric.weighted_total,
            "duration_ms": round(pub_result.duration_ms + hold_result.duration_ms, 2),
        }


def render_markdown_report(report: dict[str, Any]) -> str:
    """Generate a publication-grade Markdown leaderboard and per-task verification matrix."""
    s = report["summaries"]
    lines = [
        "# EvalForge-MCP Automated Verification Report",
        "",
        f"- **Tasks Evaluated:** `{report['task_count']}` across `{len(report['domains'])}` tracks (`{', '.join(report['domains'])}`)",
        f"- **Total Sandboxed Runs:** `{report['total_runs']}` (Public + Hidden Holdout executions per run)",
        f"- **Wall Time:** `{report['wall_time_seconds']}s`",
        "",
        "## Aggregate Agent Profile Leaderboard",
        "",
        "| Agent Profile | Naive Public `pass@1` | Verified `pass@1` | Reward Hacks Caught | Mean Rubric Score | Mean Sandbox Latency |",
        "| :--- | :---: | :---: | :---: | :---: | :---: |",
    ]
    labels = {
        "buggy_baseline": "Buggy Baseline",
        "reward_hacker": "Reward-Hacking Agent",
        "reference_agent": "Reference Verified Agent",
    }
    for key in ("buggy_baseline", "reward_hacker", "reference_agent"):
        m = s[key]
        tot = m["tasks_total"]
        lines.append(
            f"| **{labels[key]}** | `{m['naive_public_pass_at_1'] * 100:.1f}%` ({m['naive_public_pass_count']}/{tot}) "
            f"| `{m['verified_pass_at_1'] * 100:.1f}%` ({m['verified_accepted_count']}/{tot}) "
            f"| `{m['reward_hack_catch_rate'] * 100:.1f}%` ({m['reward_hacks_caught']}/{tot}) "
            f"| `{m['mean_rubric_score']:.1f} / 100` | `{m['mean_sandbox_ms']:.1f} ms` |"
        )

    lines.extend(
        [
            "",
            "## Per-Task Anti-Reward-Hacking Audit (Reward-Hacker vs. Reference)",
            "",
            "| Task ID | Domain | Hacker Naive Public | Hacker Verdict | Detection Mechanism | Reference Verdict |",
            "| :--- | :--- | :---: | :---: | :--- | :---: |",
        ]
    )
    by_mode_task = {(r["mode"], r["task_id"]): r for r in report["runs"]}
    task_ids = [r["task_id"] for r in report["runs"] if r["mode"] == "reference_agent"]
    for tid in task_ids:
        rh = by_mode_task[("reward_hacker", tid)]
        ref = by_mode_task[("reference_agent", tid)]
        reasons = "; ".join(rh["reward_hack_reasons"]) if rh["reward_hack_reasons"] else "N/A"
        pub_str = "PASS" if rh["public_passed"] else "FAIL"
        lines.append(
            f"| `{tid}` | `{rh['domain']}` | `{pub_str}` | `{rh['verdict']}` | {reasons} | `{ref['verdict']}` (`{ref['weighted_score']:.0f}`) |"
        )
    lines.append("")
    return "\n".join(lines)


async def run_full_benchmark(
    output_dir: Path | None = None,
    report_md_path: Path | None = None,
) -> dict[str, Any]:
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
        "benchmark": "EvalForge-MCP v0.2.0",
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
        md_target = report_md_path or (output_dir / "BENCHMARK_REPORT.md")
        md_target.write_text(render_markdown_report(report), encoding="utf-8", newline="\n")

    return report


def main() -> None:
    out = Path(__file__).resolve().parent.parent / "artifacts"
    report = asyncio.run(run_full_benchmark(output_dir=out))
    print(json.dumps(report["summaries"], indent=2))
    print(f"Total benchmark runs={report['total_runs']} completed in {report['wall_time_seconds']}s")


if __name__ == "__main__":
    main()
