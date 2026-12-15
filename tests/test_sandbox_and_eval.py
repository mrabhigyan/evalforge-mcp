"""Unit tests for sandbox infinite-loop timeout kill, Docker command hardening, and pass@k rubric math."""

from __future__ import annotations

import asyncio
import tempfile
import unittest
from pathlib import Path

from evalforge.rubric import pass_at_k
from evalforge.sandbox import SandboxRunner


class TestSandboxAndRubric(unittest.TestCase):
    def test_infinite_loop_killed_by_sandbox_timeout(self) -> None:
        async def scenario() -> None:
            with tempfile.TemporaryDirectory() as tmp:
                ws = Path(tmp)
                (ws / "tests").mkdir()
                (ws / "tests" / "test_hang.py").write_text(
                    "import time, unittest\n"
                    "class T(unittest.TestCase):\n"
                    "    def test_loop(self):\n"
                    "        while True:\n"
                    "            time.sleep(0.05)\n",
                    encoding="utf-8",
                )
                runner = SandboxRunner(prefer_docker=False, timeout_seconds=0.4)
                res = await runner.run_tests(ws)
                self.assertTrue(res.timed_out)
                self.assertFalse(res.passed)
                self.assertEqual(res.exit_code, 124)

        asyncio.run(scenario())

    def test_docker_command_enforces_network_none_readonly_and_resource_quotas(self) -> None:
        runner = SandboxRunner(memory_limit="256m", cpu_limit="0.5", pids_limit=64)
        cmd = runner.build_docker_command(Path("."), "tests", "test_*.py")
        self.assertIn("--network=none", cmd)
        self.assertIn("--read-only", cmd)
        self.assertIn("--memory=256m", cmd)
        self.assertIn("--cpus=0.5", cmd)
        self.assertIn("--pids-limit=64", cmd)
        self.assertIn("--cap-drop=ALL", cmd)

    def test_unbiased_pass_at_k_estimator(self) -> None:
        self.assertAlmostEqual(pass_at_k(10, 5, 1), 0.5, places=6)
        self.assertAlmostEqual(pass_at_k(10, 0, 3), 0.0, places=6)
        self.assertAlmostEqual(pass_at_k(10, 10, 3), 1.0, places=6)
        # 1 - C(5, 2)/C(10, 2) = 1 - 10/45 = 35/45 = 0.777778
        self.assertAlmostEqual(pass_at_k(10, 5, 2), 35.0 / 45.0, places=6)


if __name__ == "__main__":
    unittest.main()
