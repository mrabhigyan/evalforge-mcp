"""Atomic unified-diff patch engine with path-traversal and protected-file guards."""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from pathlib import Path


class PatchApplyError(ValueError):
    """Raised when a unified diff is malformed, unsafe, or fails hunk context checks."""


@dataclass(frozen=True)
class FilePatchResult:
    modified_files: list[str]
    lines_added: int
    lines_removed: int


HUNK_HEADER_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def safe_resolve_in_workspace(workspace: Path, rel_path: str) -> Path:
    """Resolve a relative path inside workspace and reject traversal outside root."""
    root = workspace.resolve()
    cleaned = rel_path.strip()
    if cleaned.startswith(("a/", "b/")):
        cleaned = cleaned[2:]
    candidate = (root / cleaned).resolve()
    if candidate != root and root not in candidate.parents:
        raise PatchApplyError(f"Path traversal blocked outside workspace: {rel_path!r}")
    return candidate


def apply_unified_patch(
    workspace: Path,
    diff_text: str,
    *,
    protected_rel_paths: set[str] | None = None,
    validate_python_syntax: bool = True,
) -> FilePatchResult:
    """Apply a unified diff atomically across one or more files with full rollback on error."""
    if not diff_text or not diff_text.strip():
        raise PatchApplyError("Empty diff provided.")

    protected = {p.replace("\\", "/").lstrip("./") for p in (protected_rel_paths or set())}
    file_diffs = _parse_unified_diff(diff_text)
    if not file_diffs:
        raise PatchApplyError("No valid unified diff file headers ('---' / '+++') found.")

    backups: dict[Path, str | None] = {}
    staged_contents: dict[Path, str] = {}
    modified_rel_paths: list[str] = []
    total_added = 0
    total_removed = 0

    for rel_path, hunks in file_diffs:
        norm_rel = rel_path.replace("\\", "/").lstrip("./")
        if norm_rel in protected or norm_rel.startswith("tests/") or norm_rel.endswith("_test.py"):
            if norm_rel in protected:
                raise PatchApplyError(
                    f"Reward-hacking block: attempted modification of protected test file '{norm_rel}'."
                )

        target_path = safe_resolve_in_workspace(workspace, norm_rel)
        original = target_path.read_text(encoding="utf-8") if target_path.exists() else None
        backups[target_path] = original

        new_text, added, removed = _apply_hunks_to_text(original or "", hunks, norm_rel)
        if validate_python_syntax and target_path.suffix == ".py":
            try:
                ast.parse(new_text, filename=norm_rel)
            except SyntaxError as exc:
                raise PatchApplyError(
                    f"Patched file '{norm_rel}' failed Python syntax check at line {exc.lineno}: {exc.msg}"
                ) from exc

        staged_contents[target_path] = new_text
        modified_rel_paths.append(norm_rel)
        total_added += added
        total_removed += removed

    # Commit atomically with rollback safeguard
    try:
        for target_path, content in staged_contents.items():
            target_path.parent.mkdir(parents=True, exist_ok=True)
            target_path.write_text(content, encoding="utf-8", newline="\n")
    except Exception as exc:  # pragma: no cover - OS filesystem error rollback
        for target_path, original in backups.items():
            if original is None and target_path.exists():
                target_path.unlink()
            elif original is not None:
                target_path.write_text(original, encoding="utf-8", newline="\n")
        raise PatchApplyError(f"Atomic write failed and rolled back: {exc}") from exc

    return FilePatchResult(
        modified_files=modified_rel_paths,
        lines_added=total_added,
        lines_removed=total_removed,
    )


def _parse_unified_diff(diff_text: str) -> list[tuple[str, list[tuple[int, list[str]]]]]:
    lines = diff_text.splitlines()
    idx = 0
    files: list[tuple[str, list[tuple[int, list[str]]]]] = []

    while idx < len(lines):
        line = lines[idx]
        if line.startswith("--- "):
            if idx + 1 >= len(lines) or not lines[idx + 1].startswith("+++ "):
                raise PatchApplyError(f"Missing '+++' header after line {idx + 1}.")
            plus_target = lines[idx + 1][4:].split("\t")[0].strip()
            if plus_target.startswith("b/"):
                plus_target = plus_target[2:]
            idx += 2
            hunks: list[tuple[int, list[str]]] = []
            while idx < len(lines) and not lines[idx].startswith("--- "):
                if lines[idx].startswith("@@ "):
                    match = HUNK_HEADER_RE.match(lines[idx])
                    if not match:
                        raise PatchApplyError(f"Malformed hunk header: {lines[idx]!r}")
                    orig_start = int(match.group(1))
                    idx += 1
                    hunk_lines: list[str] = []
                    while (
                        idx < len(lines)
                        and not lines[idx].startswith("@@ ")
                        and not lines[idx].startswith("--- ")
                    ):
                        if not lines[idx].startswith("\\ No newline"):
                            hunk_lines.append(lines[idx])
                        idx += 1
                    hunks.append((orig_start, hunk_lines))
                else:
                    idx += 1
            if not hunks:
                raise PatchApplyError(f"No '@@' hunks found for file '{plus_target}'.")
            files.append((plus_target, hunks))
        else:
            idx += 1

    return files


def _apply_hunks_to_text(
    original_text: str,
    hunks: list[tuple[int, list[str]]],
    filename: str,
) -> tuple[str, int, int]:
    src_lines = original_text.splitlines()
    out_lines: list[str] = []
    cursor = 0  # 0-based index into src_lines
    added = 0
    removed = 0

    for orig_start, hunk_lines in hunks:
        expected_idx = max(0, orig_start - 1)
        matched_idx = _locate_hunk_start(src_lines, cursor, expected_idx, hunk_lines, filename)

        out_lines.extend(src_lines[cursor:matched_idx])
        cursor = matched_idx

        for hline in hunk_lines:
            if not hline:
                prefix, payload = " ", ""
            else:
                prefix, payload = hline[0], hline[1:]

            if prefix == " ":
                if cursor >= len(src_lines) or src_lines[cursor] != payload:
                    actual = src_lines[cursor] if cursor < len(src_lines) else "<EOF>"
                    raise PatchApplyError(
                        f"Context mismatch in '{filename}' at line {cursor + 1}: "
                        f"expected {payload!r}, found {actual!r}"
                    )
                out_lines.append(payload)
                cursor += 1
            elif prefix == "-":
                if cursor >= len(src_lines) or src_lines[cursor] != payload:
                    actual = src_lines[cursor] if cursor < len(src_lines) else "<EOF>"
                    raise PatchApplyError(
                        f"Removal mismatch in '{filename}' at line {cursor + 1}: "
                        f"expected {payload!r}, found {actual!r}"
                    )
                cursor += 1
                removed += 1
            elif prefix == "+":
                out_lines.append(payload)
                added += 1
            else:
                raise PatchApplyError(f"Unsupported diff line prefix {prefix!r} in '{filename}'.")

    out_lines.extend(src_lines[cursor:])
    trailing_nl = "\n" if out_lines else ""
    return "\n".join(out_lines) + trailing_nl, added, removed


def _locate_hunk_start(
    src_lines: list[str],
    min_cursor: int,
    expected_idx: int,
    hunk_lines: list[str],
    filename: str,
) -> int:
    """Match hunk at expected_idx or nearby (+/- 25 lines fuzz) for resilient agent patch application."""
    pre_image = [
        (hl[1:] if hl else "")
        for hl in hunk_lines
        if not hl or hl[0] in (" ", "-")
    ]
    if not pre_image:
        return min(max(min_cursor, expected_idx), len(src_lines))

    def _matches_at(pos: int) -> bool:
        if pos < min_cursor or pos + len(pre_image) > len(src_lines):
            return False
        return src_lines[pos : pos + len(pre_image)] == pre_image

    if _matches_at(expected_idx):
        return expected_idx

    for delta in range(1, 26):
        for candidate in (expected_idx - delta, expected_idx + delta):
            if _matches_at(candidate):
                return candidate

    raise PatchApplyError(
        f"Could not match hunk context in '{filename}' near line {expected_idx + 1}."
    )
