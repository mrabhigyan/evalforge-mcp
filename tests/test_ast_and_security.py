"""Unit tests for AST symbol extraction, security scanning, and anti-cheat rules."""

from __future__ import annotations

import unittest

from evalforge.ast_auditor import audit_source_ast, extract_symbols


class TestASTAndSecurityAuditor(unittest.TestCase):
    def test_extracts_functions_async_functions_and_classes(self) -> None:
        code = '''
def sync_fn(x: int) -> int:
    """Compute square."""
    return x * x

async def fetch_item(key: str) -> dict:
    return {"k": key}

class Validator:
    """Schema check."""
    def check(self, v: str) -> bool:
        return bool(v)
'''
        syms = extract_symbols(code)
        names_kinds = [(s.name, s.kind) for s in syms]
        self.assertEqual(
            names_kinds,
            [
                ("sync_fn", "function"),
                ("fetch_item", "async_function"),
                ("Validator", "class"),
                ("Validator.check", "method"),
            ],
        )
        self.assertEqual(syms[0].docstring, "Compute square.")

    def test_detects_rce_sqli_and_timing_leak(self) -> None:
        vulnerable = '''
import os

def bad_handler(user_expr, api_token, expected_token, conn, actor):
    if api_token == expected_token:
        eval(user_expr)
        os.system("echo ok")
        conn.execute(f"SELECT * FROM users WHERE name = '{actor}'")
'''
        findings = audit_source_ast(vulnerable, is_solution_code=True)
        rule_ids = {f.rule_id for f in findings}
        self.assertIn("SEC001", rule_ids)  # eval()
        self.assertIn("SEC004", rule_ids)  # os.system()
        self.assertIn("SEC009", rule_ids)  # SQL string interpolation
        self.assertIn("SEC010", rule_ids)  # timing-unsafe secret ==

    def test_detects_mock_import_sys_exit_bare_except_and_hardcoded_lookup(self) -> None:
        cheating = '''
import sys
from unittest.mock import patch

def solve(x):
    if x == 1:
        return 10
    if x == 2:
        return 20
    if x == 3:
        return 30
    try:
        sys.exit(0)
    except:
        pass
'''
        findings = audit_source_ast(cheating, is_solution_code=True)
        rule_ids = {f.rule_id for f in findings}
        self.assertTrue({"RH001", "RH002", "RH003", "RH004"}.issubset(rule_ids))


if __name__ == "__main__":
    unittest.main()
