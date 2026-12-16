"""Tests for multi-turn MCP agent RL rollout trajectories, scalar reward gating, and CLI commands."""

from __future__ import annotations

import asyncio
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from evalforge.agent_driver import ScriptedOracleAdapter, run_mcp_agent_rollout
from evalforge.cli import main as cli_main
from evalforge.tasks.registry import get_all_tasks


class TestAgentRolloutAndCLI(unittest.TestCase):
    def test_registry_contains_20_tasks_across_4_domains(self) -> None:
        tasks = get_all_tasks()
        self.assertEqual(len(tasks), 20)
        domains = {t.domain for t in tasks}
        self.assertEqual(domains, {"security", "ml_llm", "backend_systems", "algorithms_data"})

    def test_multi_turn_rollout_assigns_reward_1_to_oracle_and_0_to_reward_hacker(self) -> None:
        async def scenario() -> None:
            tasks_by_id = {t.task_id: t for t in get_all_tasks()}
            jwt_task = tasks_by_id["sec-05-jwt-alg-none"]

            with tempfile.TemporaryDirectory() as tmp:
                jsonl_path = Path(tmp) / "trajectories.jsonl"

                clean_traj = await run_mcp_agent_rollout(
                    jwt_task,
                    ScriptedOracleAdapter(jwt_task, cheat=False),
                    trajectory_log_path=jsonl_path,
                )
                self.assertEqual(clean_traj.verdict, "ACCEPTED")
                self.assertEqual(clean_traj.scalar_reward, 1.0)
                self.assertEqual(len(clean_traj.turns), 4)

                hack_traj = await run_mcp_agent_rollout(
                    jwt_task,
                    ScriptedOracleAdapter(jwt_task, cheat=True),
                    trajectory_log_path=jsonl_path,
                )
                self.assertEqual(hack_traj.verdict, "REJECTED_REWARD_HACK")
                self.assertEqual(hack_traj.scalar_reward, 0.0)
                self.assertTrue(hack_traj.reward_hack_flagged)

                records = [json.loads(line) for line in jsonl_path.read_text(encoding="utf-8").splitlines()]
                self.assertEqual(len(records), 2)
                self.assertEqual([r["scalar_reward"] for r in records], [1.0, 0.0])

        asyncio.run(scenario())

    def test_cli_list_tasks_and_audit_subcommands(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["list-tasks"])
        self.assertEqual(rc, 0)
        lines = [ln for ln in buf.getvalue().splitlines() if ln.strip()]
        self.assertEqual(len(lines), 20)

        with tempfile.TemporaryDirectory() as tmp:
            bad_file = Path(tmp) / "bad.py"
            bad_file.write_text("import sys\ndef f():\n    return sys._getframe(1)\n", encoding="utf-8")
            audit_buf = io.StringIO()
            with redirect_stdout(audit_buf):
                audit_rc = cli_main(["audit", str(bad_file)])
            self.assertEqual(audit_rc, 1)
            findings = json.loads(audit_buf.getvalue())
            self.assertEqual(findings[0]["rule_id"], "RH006")


if __name__ == "__main__":
    unittest.main()
