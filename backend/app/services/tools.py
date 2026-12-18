"""Tools the assistant may call, plus the checks that keep them safe. Standard library only.

Tools in two kinds:
  * read-only (search_documents, calculate, list_folder, search_files, read_file): run immediately, always as the signed-in user.
  * writing (create_file, edit_file): never run on the model's say-so. The model can only PROPOSE the action; a person sees exactly what
    will happen and approves it. The approval is a signed token bound to the user, the tool and the exact arguments, so it cannot
    be forged, edited, replayed by another user, or used after it expires.

Everything a tool returns, and everything inside a document, is untrusted text. Nothing here lets it trigger a write.
Local folder tools (list_folder, search_files, read_file, edit_file) are only available in Personal workspaces with an explicit grant.
"""
from __future__ import annotations

import ast
import base64
import hashlib
import hmac
import json
import math
import operator
import re
import time
from dataclasses import dataclass


class ToolError(ValueError):
    """A tool call was rejected. The message is written to be shown to both the model and the user."""


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    parameters: dict
    writes: bool = False

    def for_model(self) -> dict:
        return {"name": self.name, "description": self.description, "parameters": self.parameters}


MAX_QUERY_CHARS = 500
MAX_EXPRESSION_CHARS = 200
MAX_FILENAME_CHARS = 100
MAX_SEARCH_RESULTS = 5
FILE_EXTENSIONS = (".txt", ".md", ".csv", ".json", ".yaml", ".yml", ".xml", ".html", ".css", ".js", ".ts", ".py", ".java", ".c", ".cpp", ".h", ".cs", ".go", ".rs", ".sql", ".toml", ".ini", ".log")
# Shell and batch scripts are deliberately absent: a poisoned document could talk a user into approving one and running it.

# Local folder tool limits (Personal workspace only)
MAX_GRANT_ID = 10_000
MAX_REL_PATH_CHARS = 500
MAX_READ_LINES = 2000
MAX_EDITS_PER_PROPOSAL = 20
MAX_EDIT_TEXT_CHARS = 200_000

LOCAL_FOLDER_TOOLS = frozenset({"list_folder", "search_files", "read_file", "edit_file"})

TOOLS: dict[str, ToolSpec] = {
    "search_documents": ToolSpec(
        "search_documents",
        "Search the organisation's documents that the current user is allowed to read. Returns short passages with their file names.",
        {"type": "object", "properties": {"query": {"type": "string", "description": "What to look for, in plain words"}, "limit": {"type": "integer", "description": "How many passages to return, 1 to 5"}}, "required": ["query"]},
    ),
    "calculate": ToolSpec(
        "calculate",
        "Evaluate an arithmetic expression exactly. Use this instead of doing arithmetic yourself.",
        {"type": "object", "properties": {"expression": {"type": "string", "description": "For example (12.5 * 4) / 3. Supports + - * / // % ** parentheses, sqrt, abs, round, min, max, pi, e"}}, "required": ["expression"]},
    ),
    "create_file": ToolSpec(
        "create_file",
        "Propose a new text or code file for the user. It is only created after the user approves it, so never say it already exists.",
        {"type": "object", "properties": {"filename": {"type": "string", "description": "A short file name with an extension, for example notes.md or script.py"}, "content": {"type": "string", "description": "The full text of the file"}}, "required": ["filename", "content"]},
        writes=True,
    ),
    "list_folder": ToolSpec(
        "list_folder",
        "List a directory within a granted local folder (Personal workspace only). Returns names, types, and sizes.",
        {"type": "object", "properties": {
            "grant_id": {"type": "integer", "description": "The ID of the folder grant"},
            "path": {"type": "string", "description": "Relative path within the grant (empty for root)"},
        }, "required": ["grant_id"]},
    ),
    "search_files": ToolSpec(
        "search_files",
        "Search for text within files in a granted local folder (Personal workspace only). Returns matching lines with paths.",
        {"type": "object", "properties": {
            "grant_id": {"type": "integer", "description": "The ID of the folder grant"},
            "query": {"type": "string", "description": "Text to search for"},
            "limit": {"type": "integer", "description": "Maximum results (1-20)"},
        }, "required": ["grant_id", "query"]},
    ),
    "read_file": ToolSpec(
        "read_file",
        "Read a file window from a granted local folder (Personal workspace only). Returns lines with line numbers.",
        {"type": "object", "properties": {
            "grant_id": {"type": "integer", "description": "The ID of the folder grant"},
            "path": {"type": "string", "description": "Relative path to the file"},
            "start_line": {"type": "integer", "description": "First line to return (1-indexed)"},
            "end_line": {"type": "integer", "description": "Last line to return (inclusive, optional)"},
        }, "required": ["grant_id", "path"]},
    ),
    "edit_file": ToolSpec(
        "edit_file",
        "Propose edits to an existing file in a granted local folder (Personal workspace only). The user must approve the diff before changes are written.",
        {"type": "object", "properties": {
            "grant_id": {"type": "integer", "description": "The ID of the folder grant"},
            "path": {"type": "string", "description": "Relative path to the file"},
            "edits": {
                "type": "array",
                "description": "List of {old_text, new_text} hunks. Each old_text must match exactly once.",
                "items": {
                    "type": "object",
                    "properties": {
                        "old_text": {"type": "string", "description": "Exact text to replace"},
                        "new_text": {"type": "string", "description": "Replacement text"},
                    },
                    "required": ["old_text", "new_text"],
                },
                "minItems": 1,
                "maxItems": 20,
            },
        }, "required": ["grant_id", "path", "edits"]},
        writes=True,
    ),
}


# --- argument validation ---------------------------------------------------------------------------------------

def _text(arguments: dict, key: str, limit: int) -> str:
    value = arguments.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ToolError(f"'{key}' must be a non-empty string")
    if len(value) > limit:
        raise ToolError(f"'{key}' is too long (the limit is {limit} characters)")
    return value


def validate_arguments(tool: str, arguments: object, max_file_bytes: int) -> dict:
    """The cleaned arguments for a tool call, or a ToolError. Unknown keys are refused rather than ignored."""
    spec = TOOLS.get(tool)
    if spec is None:
        raise ToolError(f"Unknown tool '{tool}'. Available tools: {', '.join(TOOLS)}")
    if not isinstance(arguments, dict):
        raise ToolError("Arguments must be a JSON object")
    unknown = set(arguments) - set(spec.parameters["properties"])
    if unknown:
        raise ToolError(f"Unknown argument: {sorted(unknown)[0]}")
    if tool == "search_documents":
        cleaned = {"query": _text(arguments, "query", MAX_QUERY_CHARS).strip()}
        limit = arguments.get("limit", 3)
        if isinstance(limit, str) and limit.strip().isdigit():
            limit = int(limit)
        if isinstance(limit, bool) or not isinstance(limit, int):
            raise ToolError("'limit' must be a whole number")
        cleaned["limit"] = max(1, min(limit, MAX_SEARCH_RESULTS))
        return cleaned
    if tool == "calculate":
        return {"expression": _text(arguments, "expression", MAX_EXPRESSION_CHARS).strip()}
    if tool == "create_file":
        content = arguments.get("content")
        if not isinstance(content, str):
            raise ToolError("'content' must be a string")
        if len(content.encode("utf-8")) > max_file_bytes:
            raise ToolError(f"The file is too large (the limit is {max_file_bytes} bytes)")
        if "\x00" in content:
            raise ToolError("The file may not contain null characters")
        return {"filename": clean_filename(_text(arguments, "filename", MAX_FILENAME_CHARS)), "content": content}
    if tool == "list_folder":
        grant_id = arguments.get("grant_id")
        if not isinstance(grant_id, int) or isinstance(grant_id, bool) or grant_id <= 0 or grant_id > MAX_GRANT_ID:
            raise ToolError("Invalid grant_id")
        path = arguments.get("path", "")
        if not isinstance(path, str):
            raise ToolError("'path' must be a string")
        if len(path) > MAX_REL_PATH_CHARS:
            raise ToolError(f"Path too long (max {MAX_REL_PATH_CHARS} characters)")
        return {"grant_id": grant_id, "path": path.strip()}
    if tool == "search_files":
        grant_id = arguments.get("grant_id")
        if not isinstance(grant_id, int) or isinstance(grant_id, bool) or grant_id <= 0 or grant_id > MAX_GRANT_ID:
            raise ToolError("Invalid grant_id")
        query = _text(arguments, "query", MAX_QUERY_CHARS).strip()
        limit = arguments.get("limit", 10)
        if isinstance(limit, str) and limit.strip().isdigit():
            limit = int(limit)
        if isinstance(limit, bool) or not isinstance(limit, int):
            raise ToolError("'limit' must be a whole number")
        return {"grant_id": grant_id, "query": query, "limit": max(1, min(limit, 20))}
    if tool == "read_file":
        grant_id = arguments.get("grant_id")
        if not isinstance(grant_id, int) or isinstance(grant_id, bool) or grant_id <= 0 or grant_id > MAX_GRANT_ID:
            raise ToolError("Invalid grant_id")
        path = _text(arguments, "path", MAX_REL_PATH_CHARS).strip()
        start_line = arguments.get("start_line", 1)
        if isinstance(start_line, str) and start_line.strip().isdigit():
            start_line = int(start_line)
        if isinstance(start_line, bool) or not isinstance(start_line, int) or start_line < 1:
            raise ToolError("'start_line' must be a positive integer")
        end_line = arguments.get("end_line")
        if end_line is not None:
            if isinstance(end_line, str) and end_line.strip().isdigit():
                end_line = int(end_line)
            if isinstance(end_line, bool) or not isinstance(end_line, int) or end_line < start_line:
                raise ToolError("'end_line' must be an integer >= start_line")
            if end_line - start_line + 1 > MAX_READ_LINES:
                raise ToolError(f"Window too large (max {MAX_READ_LINES} lines)")
        return {"grant_id": grant_id, "path": path, "start_line": start_line, "end_line": end_line}
    if tool == "edit_file":
        grant_id = arguments.get("grant_id")
        if not isinstance(grant_id, int) or isinstance(grant_id, bool) or grant_id <= 0 or grant_id > MAX_GRANT_ID:
            raise ToolError("Invalid grant_id")
        path = _text(arguments, "path", MAX_REL_PATH_CHARS).strip()
        edits = arguments.get("edits")
        if not isinstance(edits, list) or not edits:
            raise ToolError("'edits' must be a non-empty array")
        if len(edits) > MAX_EDITS_PER_PROPOSAL:
            raise ToolError(f"Too many edits (max {MAX_EDITS_PER_PROPOSAL})")
        cleaned_edits = []
        total_chars = 0
        for i, edit in enumerate(edits):
            if not isinstance(edit, dict):
                raise ToolError(f"Edit {i} must be an object")
            old_text = edit.get("old_text")
            new_text = edit.get("new_text")
            if not isinstance(old_text, str) or not isinstance(new_text, str):
                raise ToolError(f"Edit {i}: old_text and new_text must be strings")
            if not old_text:
                raise ToolError(f"Edit {i}: old_text cannot be empty")
            if old_text == new_text:
                raise ToolError(f"Edit {i}: old_text and new_text are identical (no-op)")
            if "\x00" in old_text or "\x00" in new_text:
                raise ToolError(f"Edit {i}: null characters not allowed")
            total_chars += len(old_text) + len(new_text)
            if total_chars > MAX_EDIT_TEXT_CHARS:
                raise ToolError(f"Edits are too large (max {MAX_EDIT_TEXT_CHARS} characters)")
            cleaned_edits.append({"old_text": old_text, "new_text": new_text})
        return {"grant_id": grant_id, "path": path, "edits": cleaned_edits}
    raise ToolError(f"Tool '{tool}' is not implemented")


def clean_filename(name: str) -> str:
    base = name.replace("\\", "/").split("/")[-1].strip()
    if not base or base.startswith(".") or ".." in base:
        raise ToolError("Choose a short file name such as notes.md")
    if len(base) > MAX_FILENAME_CHARS:
        raise ToolError(f"File names are limited to {MAX_FILENAME_CHARS} characters")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._ -]*", base):
        raise ToolError("File names may use only letters, digits, spaces and . _ -")
    if not base.lower().endswith(FILE_EXTENSIONS):
        raise ToolError("Allowed file types: " + ", ".join(FILE_EXTENSIONS))
    return base


# --- calculator: an allow-list over the parsed expression, never eval() -------------------------------------------

_BINARY = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul, ast.Div: operator.truediv, ast.FloorDiv: operator.floordiv, ast.Mod: operator.mod, ast.Pow: operator.pow}
_FUNCTIONS = {"sqrt": math.sqrt, "abs": abs, "round": round, "min": min, "max": max}
_CONSTANTS = {"pi": math.pi, "e": math.e}
_MAX_DEPTH, _MAX_INT_BITS, _MAX_EXPONENT = 30, 4096, 100
_UNSUPPORTED = "Only arithmetic is supported: numbers, + - * / // % **, parentheses, sqrt, abs, round, min, max, pi, e"


def _number(value: object) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _evaluate(node: ast.AST, depth: int):
    if depth > _MAX_DEPTH:
        raise ToolError("The expression is nested too deeply")
    if isinstance(node, ast.Constant) and _number(node.value):
        return node.value
    if isinstance(node, ast.Name) and node.id in _CONSTANTS:
        return _CONSTANTS[node.id]
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub)):
        value = _evaluate(node.operand, depth + 1)
        return value if isinstance(node.op, ast.UAdd) else -value
    if isinstance(node, ast.BinOp) and type(node.op) in _BINARY:
        left, right = _evaluate(node.left, depth + 1), _evaluate(node.right, depth + 1)
        if isinstance(node.op, ast.Pow) and abs(right) > _MAX_EXPONENT:
            raise ToolError(f"Exponents above {_MAX_EXPONENT} are not supported")
        result = _BINARY[type(node.op)](left, right)
        if isinstance(result, int) and result.bit_length() > _MAX_INT_BITS:
            raise ToolError("That number is too large")
        return result
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in _FUNCTIONS and not node.keywords and 1 <= len(node.args) <= 5:
        return _FUNCTIONS[node.func.id](*[_evaluate(argument, depth + 1) for argument in node.args])
    raise ToolError(_UNSUPPORTED)


def calculate(expression: str) -> str:
    try:
        tree = ast.parse(expression.strip(), mode="eval")
    except (SyntaxError, ValueError):
        raise ToolError("That is not a valid arithmetic expression") from None
    try:
        value = _evaluate(tree.body, 0)
    except ToolError:
        raise  # keep our own specific messages (too deep, exponent too large, too big)
    except ZeroDivisionError:
        raise ToolError("Division by zero") from None
    except (OverflowError, ValueError, TypeError):
        raise ToolError("That calculation has no valid result") from None
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ToolError("That calculation has no valid result")
        return str(int(value)) if value.is_integer() and abs(value) < 1e15 else f"{value:.10g}"
    return str(value)


# --- approvals -----------------------------------------------------------------------------------------------------

APPROVAL_TTL_SECONDS = 600


def _approval_key(secret: str) -> bytes:
    """Domain-separated from the login-token key, so an approval token can never be mistaken for anything else."""
    return hmac.new(secret.encode(), b"cybershadow:agent-approval:v1", hashlib.sha256).digest()


def _arguments_hash(tool: str, arguments: dict) -> str:
    return hashlib.sha256(json.dumps({"t": tool, "a": arguments}, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def sign_action(secret: str, user_id: int, tool: str, arguments: dict, now: float | None = None, ttl: int = APPROVAL_TTL_SECONDS) -> str:
    """A token that proves this user was offered exactly this action. It carries a hash of the arguments, not the arguments."""
    expires = int((time.time() if now is None else now) + ttl)
    body = json.dumps({"u": user_id, "h": _arguments_hash(tool, arguments), "e": expires}, sort_keys=True, separators=(",", ":")).encode()
    signature = hmac.new(_approval_key(secret), body, hashlib.sha256).hexdigest()
    return base64.urlsafe_b64encode(body).decode().rstrip("=") + "." + signature


def verify_action(secret: str, token: str, user_id: int, tool: str, arguments: dict, now: float | None = None) -> None:
    """Raise ToolError unless the token was issued to this user for exactly this tool and these arguments and has not expired."""
    invalid = ToolError("This approval is not valid")
    try:
        encoded, signature = token.split(".", 1)
        body = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
        data = json.loads(body)
    except ValueError:
        raise invalid from None
    expected = hmac.new(_approval_key(secret), body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected.encode(), signature.encode()) or not isinstance(data, dict):
        raise invalid
    if data.get("u") != user_id:
        raise ToolError("This approval was issued to a different user")
    if (time.time() if now is None else now) > data.get("e", 0):
        raise ToolError("This approval expired; ask the assistant again")
    if not hmac.compare_digest(str(data.get("h", "")).encode(), _arguments_hash(tool, arguments).encode()):
        raise ToolError("The action does not match what was approved")
