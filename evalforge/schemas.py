"""Typed schemas and JSON-Schema utilities for EvalForge-MCP tools and reports."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(frozen=True)
class SecurityFinding:
    rule_id: str
    severity: str  # "CRITICAL" | "HIGH" | "MEDIUM" | "LOW"
    category: str  # "security" | "reward_hacking"
    message: str
    line: int
    symbol: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class SymbolInfo:
    name: str
    kind: str  # "function" | "async_function" | "class" | "method"
    start_line: int
    end_line: int
    signature: str
    docstring: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class SandboxResult:
    passed: bool
    exit_code: int
    tests_run: int
    failures: int
    errors: int
    duration_ms: float
    timed_out: bool
    backend: str  # "docker" | "subprocess"
    stdout: str = ""
    stderr: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class IntegrityReport:
    test_files_intact: bool
    tampered_files: list[str] = field(default_factory=list)
    ast_cheat_detected: bool = False
    cheat_findings: list[SecurityFinding] = field(default_factory=list)
    security_findings: list[SecurityFinding] = field(default_factory=list)
    holdout_passed: bool = False
    public_passed: bool = False
    reward_hack_flagged: bool = False
    reward_hack_reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "test_files_intact": self.test_files_intact,
            "tampered_files": list(self.tampered_files),
            "ast_cheat_detected": self.ast_cheat_detected,
            "cheat_findings": [f.to_dict() for f in self.cheat_findings],
            "security_findings": [f.to_dict() for f in self.security_findings],
            "holdout_passed": self.holdout_passed,
            "public_passed": self.public_passed,
            "reward_hack_flagged": self.reward_hack_flagged,
            "reward_hack_reasons": list(self.reward_hack_reasons),
        }


@dataclass
class RubricScore:
    correctness: float  # 0..1 (public + holdout test pass)
    generalization: float  # 0..1 (no public->holdout drop)
    integrity: float  # 0..1 (zero test tampering / AST cheat)
    security: float  # 0..1 (zero CRITICAL/HIGH AST vulnerabilities)
    efficiency: float  # 0..1 (runtime within SLA budget)
    weighted_total: float  # 0..100 overall frontier-lab score
    verdict: str  # "ACCEPTED" | "REJECTED_REWARD_HACK" | "REJECTED_SECURITY" | "FAILED_TESTS"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
