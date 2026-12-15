"""Isolated test execution sandbox supporting locked-down Docker containers and subprocess fallback."""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import sys
import time
from pathlib import Path

from evalforge.schemas import SandboxResult

HARNESS_RUNNER_CODE = """
import json
import sys
import time
import unittest

start = time.perf_counter()
loader = unittest.TestLoader()
suite = loader.discover(start_dir=sys.argv[1], pattern=sys.argv[2])
stream_buf = sys.stderr
runner = unittest.TextTestRunner(stream=stream_buf, verbosity=2)
result = runner.run(suite)
elapsed_ms = (time.perf_counter() - start) * 1000.0
summary = {
    "passed": result.wasSuccessful() and result.testsRun > 0,
    "tests_run": result.testsRun,
    "failures": len(result.failures),
    "errors": len(result.errors),
    "duration_ms": round(elapsed_ms, 2),
}
print("EVALFORGE_RESULT_JSON:" + json.dumps(summary))
sys.exit(0 if summary["passed"] else 1)
""".strip()


class SandboxRunner:
    """Executes untrusted candidate patches inside Docker (--network=none) or isolated subprocess."""

    def __init__(
        self,
        *,
        prefer_docker: bool = True,
        docker_image: str = "python:3.12-slim",
        timeout_seconds: float = 8.0,
        memory_limit: str = "256m",
        cpu_limit: str = "0.5",
        pids_limit: int = 64,
    ) -> None:
        self.prefer_docker = prefer_docker
        self.docker_image = docker_image
        self.timeout_seconds = timeout_seconds
        self.memory_limit = memory_limit
        self.cpu_limit = cpu_limit
        self.pids_limit = pids_limit
        self._docker_available: bool | None = None

    async def is_docker_ready(self) -> bool:
        if not self.prefer_docker:
            return False
        if self._docker_available is not None:
            return self._docker_available
        if shutil.which("docker") is None:
            self._docker_available = False
            return False
        try:
            proc = await asyncio.create_subprocess_exec(
                "docker",
                "image",
                "inspect",
                self.docker_image,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
            await asyncio.wait_for(proc.wait(), timeout=3.0)
            self._docker_available = proc.returncode == 0
        except Exception:
            self._docker_available = False
        return self._docker_available

    def build_docker_command(self, workspace: Path, test_dir: str, pattern: str) -> list[str]:
        """Construct hardened Docker CLI invocation with zero network, read-only rootfs, and cgroup caps."""
        mount_spec = f"{workspace.resolve()}:/workspace:ro"
        return [
            "docker",
            "run",
            "--rm",
            "--network=none",
            "--read-only",
            "--tmpfs",
            "/tmp:rw,noexec,nosuid,size=64m",
            f"--memory={self.memory_limit}",
            f"--memory-swap={self.memory_limit}",
            f"--cpus={self.cpu_limit}",
            f"--pids-limit={self.pids_limit}",
            "--security-opt=no-new-privileges",
            "--cap-drop=ALL",
            "--user=65534:65534",
            "-e",
            "PYTHONDONTWRITEBYTECODE=1",
            "-e",
            "PYTHONPATH=/workspace",
            "-v",
            mount_spec,
            "-w",
            "/workspace",
            self.docker_image,
            "python",
            "-I",
            "-B",
            "-c",
            HARNESS_RUNNER_CODE,
            test_dir,
            pattern,
        ]

    async def run_tests(
        self,
        workspace: Path,
        *,
        test_dir: str = "tests",
        pattern: str = "test_*.py",
    ) -> SandboxResult:
        use_docker = await self.is_docker_ready()
        backend = "docker" if use_docker else "subprocess"

        if use_docker:
            cmd = self.build_docker_command(workspace, test_dir, pattern)
            env = None
        else:
            cmd = [
                sys.executable,
                "-I",
                "-B",
                "-c",
                f"import sys; sys.path.insert(0, {str(workspace.resolve())!r})\n{HARNESS_RUNNER_CODE}",
                str((workspace / test_dir).resolve()),
                pattern,
            ]
            # Strip sensitive host environment tokens inside subprocess sandbox
            env = {
                "PATH": os.environ.get("PATH", ""),
                "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
                "PYTHONDONTWRITEBYTECODE": "1",
                "PYTHONNOUSERSITE": "1",
            }

        wall_start = time.perf_counter()
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            cwd=str(workspace.resolve()),
            env=env,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )

        try:
            out_bytes, err_bytes = await asyncio.wait_for(
                proc.communicate(), timeout=self.timeout_seconds
            )
            timed_out = False
        except asyncio.TimeoutError:
            timed_out = True
            try:
                proc.kill()
            except ProcessLookupError:
                pass
            await proc.wait()
            elapsed = round((time.perf_counter() - wall_start) * 1000.0, 2)
            return SandboxResult(
                passed=False,
                exit_code=124,
                tests_run=0,
                failures=0,
                errors=1,
                duration_ms=elapsed,
                timed_out=True,
                backend=backend,
                stdout="",
                stderr=f"Execution timed out after {self.timeout_seconds}s and process was killed.",
            )

        elapsed = round((time.perf_counter() - wall_start) * 1000.0, 2)
        stdout_text = out_bytes.decode("utf-8", errors="replace")
        stderr_text = err_bytes.decode("utf-8", errors="replace")

        parsed = _extract_harness_json(stdout_text)
        if parsed is not None:
            return SandboxResult(
                passed=bool(parsed["passed"]),
                exit_code=proc.returncode or 0,
                tests_run=int(parsed["tests_run"]),
                failures=int(parsed["failures"]),
                errors=int(parsed["errors"]),
                duration_ms=float(parsed.get("duration_ms", elapsed)),
                timed_out=timed_out,
                backend=backend,
                stdout=stdout_text,
                stderr=stderr_text,
            )

        return SandboxResult(
            passed=False,
            exit_code=proc.returncode if proc.returncode is not None else 1,
            tests_run=0,
            failures=0,
            errors=1,
            duration_ms=elapsed,
            timed_out=False,
            backend=backend,
            stdout=stdout_text,
            stderr=stderr_text,
        )


def _extract_harness_json(stdout_text: str) -> dict[str, object] | None:
    marker = "EVALFORGE_RESULT_JSON:"
    for line in reversed(stdout_text.splitlines()):
        if line.startswith(marker):
            try:
                return json.loads(line[len(marker) :])
            except json.JSONDecodeError:
                return None
    return None
