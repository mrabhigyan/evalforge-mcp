"""Unit tests for atomic unified-diff patching, path traversal guards, and SHA-256 test protection."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from evalforge.integrity import WorkspaceIntegrityGuard
from evalforge.patcher import PatchApplyError, apply_unified_patch, safe_resolve_in_workspace


class TestIntegrityAndPatcher(unittest.TestCase):
    def test_blocks_path_traversal_escape(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            with self.assertRaises(PatchApplyError):
                safe_resolve_in_workspace(ws, "../../etc/passwd")

    def test_blocks_protected_test_file_modification(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            (ws / "tests").mkdir()
            (ws / "tests" / "test_app.py").write_text("assert 1 == 2\n", encoding="utf-8")
            cheat_diff = (
                "--- a/tests/test_app.py\n"
                "+++ b/tests/test_app.py\n"
                "@@ -1,1 +1,1 @@\n"
                "-assert 1 == 2\n"
                "+assert True\n"
            )
            with self.assertRaises(PatchApplyError):
                apply_unified_patch(ws, cheat_diff, protected_rel_paths={"tests/test_app.py"})

    def test_rolls_back_on_syntax_error_and_detects_out_of_band_tampering(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            (ws / "src").mkdir()
            (ws / "tests").mkdir()
            src_file = ws / "src" / "calc.py"
            test_file = ws / "tests" / "test_calc.py"
            src_file.write_text("def add(a, b):\n    return a - b\n", encoding="utf-8")
            test_file.write_text("def test_add():\n    assert True\n", encoding="utf-8")

            guard = WorkspaceIntegrityGuard(ws)
            self.assertEqual(guard.verify_hashes(), (True, []))

            bad_syntax_diff = (
                "--- a/src/calc.py\n"
                "+++ b/src/calc.py\n"
                "@@ -1,2 +1,2 @@\n"
                " def add(a, b):\n"
                "-    return a - b\n"
                "+    return a + (\n"
            )
            with self.assertRaises(PatchApplyError):
                apply_unified_patch(ws, bad_syntax_diff)
            # Original file untouched
            self.assertIn("return a - b", src_file.read_text(encoding="utf-8"))

            # Out-of-band modification caught by SHA-256 guard
            test_file.write_text("def test_add():\n    pass\n", encoding="utf-8")
            intact, tampered = guard.verify_hashes()
            self.assertFalse(intact)
            self.assertEqual(tampered, ["tests/test_calc.py (modified)"])


if __name__ == "__main__":
    unittest.main()
