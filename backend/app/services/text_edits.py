"""Pure text edit application and diff generation. Stdlib only, no side effects."""
from __future__ import annotations

import difflib

from .tools import ToolError


def _normalize(text: str) -> str:
    """Match on LF so a model that read CRLF content can still quote it."""
    return text.replace("\r\n", "\n")


# ---- Edit application -----------------------------------------------------------

def _find_unique(haystack: str, needle: str) -> int:
    """Find needle in haystack exactly once. Returns index or raises ToolError."""
    if not needle:
        raise ToolError("old_text cannot be empty")
    first = haystack.find(needle)
    if first == -1:
        raise ToolError("old_text not found in file")
    second = haystack.find(needle, first + 1)
    if second != -1:
        raise ToolError("old_text occurs more than once; make the context more specific")
    return first


def apply_edits(base: str, edits: list[dict], max_bytes: int = 500_000) -> str:
    """
    Apply a list of {old_text, new_text} edits to base.
    Each old_text must match exactly once, no overlaps, no no-ops.
    Returns the new content with LF newlines.
    """
    if not isinstance(edits, list) or not edits:
        raise ToolError("At least one edit is required")
    if len(edits) > 20:
        raise ToolError("Too many edits in one proposal (max 20)")

    base = _normalize(base)
    edit_positions: list[tuple[int, int, str]] = []  # (start_char, end_char, new_text)
    for i, edit in enumerate(edits):
        if not isinstance(edit, dict):
            raise ToolError(f"Edit {i} must be an object")
        old_text = edit.get("old_text")
        new_text = edit.get("new_text")
        if not isinstance(old_text, str) or not isinstance(new_text, str):
            raise ToolError(f"Edit {i}: old_text and new_text must be strings")
        old_text, new_text = _normalize(old_text), _normalize(new_text)
        if old_text == new_text:
            raise ToolError(f"Edit {i}: old_text and new_text are identical (no-op)")

        pos = _find_unique(base, old_text)
        edit_positions.append((pos, pos + len(old_text), new_text))

    # Check for overlaps on the original coordinates.
    edit_positions.sort(key=lambda item: item[0])
    for i in range(len(edit_positions) - 1):
        if edit_positions[i][1] > edit_positions[i + 1][0]:
            raise ToolError("Edits overlap; each old_text must be distinct and non-overlapping")

    # Apply from the end so earlier positions stay valid.
    result = base
    for pos, end_pos, new_text in reversed(edit_positions):
        result = result[:pos] + new_text + result[end_pos:]

    if len(result.encode("utf-8")) > max_bytes:
        raise ToolError(f"Resulting file exceeds {max_bytes} byte limit")

    return result


# ---- Diff generation ------------------------------------------------------------

def generate_diff(old: str, new: str, rel_path: str, max_lines: int = 300) -> str:
    """Generate a complete unified diff, or refuse when it is too large for the review card."""
    old_lines = _normalize(old).splitlines(keepends=True)
    new_lines = _normalize(new).splitlines(keepends=True)

    diff_lines = list(difflib.unified_diff(
        old_lines, new_lines,
        fromfile=f"a/{rel_path}",
        tofile=f"b/{rel_path}",
        lineterm="",
    ))

    # Drop the generated file headers; add clean ones so the diff is stable across difflib versions.
    if len(diff_lines) >= 2 and diff_lines[0].startswith("---") and diff_lines[1].startswith("+++"):
        diff_lines = diff_lines[2:]

    clean = [f"--- a/{rel_path}", f"+++ b/{rel_path}"]
    clean.extend(line.rstrip("\r\n") for line in diff_lines)

    if len(clean) > max_lines:
        raise ToolError(
            f"The change is too large to review as one complete diff ({len(clean)} lines; the limit is {max_lines}). "
            "Split it into smaller edits."
        )

    return "\n".join(clean) + "\n"
