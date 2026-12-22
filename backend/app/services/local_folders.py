"""Local folder access for Personal workspaces.

A user explicitly grants a folder root via the native Electron picker.
Every access re-validates containment under that canonical root.
No symlinks, junctions, hard-linked files, or absolute paths are accepted.
"""
from __future__ import annotations

import hashlib
import os
import re
import stat
import tempfile
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..config import get_settings
from ..models import ApprovalNonce, LocalFolderGrant, User
from .tools import ToolError

# ---- Constants ------------------------------------------------------------------

MAX_GRANTS_PER_USER = 10
MAX_LIST_DEPTH = 3
MAX_LIST_ENTRIES = 200
MAX_SEARCH_FILES = 100
MAX_SEARCH_DIRS = 500
MAX_SEARCH_BYTES = 2_000_000
MAX_READ_BYTES = 100_000
MAX_READ_LINES = 2000
MAX_EDITS_PER_PROPOSAL = 20
MAX_EDIT_BYTES = 500_000
MAX_DIFF_LINES = 300

# Extensions the assistant may touch (text/code). Shell, batch, PowerShell and executable
# files are deliberately absent: a poisoned document could talk a user into approving one.
ALLOWED_EXTENSIONS = (
    ".txt", ".md", ".csv", ".json", ".yaml", ".yml", ".xml", ".html", ".css", ".js", ".ts",
    ".py", ".java", ".c", ".cpp", ".h", ".hpp", ".cs", ".go", ".rs", ".sql", ".toml", ".ini",
    ".cfg", ".conf", ".log",
    ".vue", ".jsx", ".tsx", ".svelte", ".astro",
    ".rb", ".php", ".swift", ".kt", ".scala", ".clj", ".fs", ".ml",
    ".dart", ".lua", ".pl", ".r", ".m", ".mm", ".vb",
)

# Patterns to skip (hidden files, build output, secrets)
SKIP_NAME_PATTERNS = [
    re.compile(r"^\..*"),           # dotfiles/dotdirs
    re.compile(r"^node_modules$", re.IGNORECASE),
    re.compile(r"^__pycache__$", re.IGNORECASE),
    re.compile(r"^\.git$", re.IGNORECASE),
    re.compile(r"^\.venv$", re.IGNORECASE),
    re.compile(r"^venv$", re.IGNORECASE),
    re.compile(r"^env$", re.IGNORECASE),
    re.compile(r"^dist$", re.IGNORECASE),
    re.compile(r"^build$", re.IGNORECASE),
    re.compile(r"^target$", re.IGNORECASE),
    re.compile(r"^\.next$", re.IGNORECASE),
    re.compile(r"^\.cache$", re.IGNORECASE),
    re.compile(r"^coverage$", re.IGNORECASE),
    re.compile(r"^\.pytest_cache$", re.IGNORECASE),
    re.compile(r"^.*\.pem$", re.IGNORECASE),
    re.compile(r"^.*\.key$", re.IGNORECASE),
    re.compile(r"^.*\.p12$", re.IGNORECASE),
    re.compile(r"^.*\.pfx$", re.IGNORECASE),
    re.compile(r"^.*\.jks$", re.IGNORECASE),
    re.compile(r"^.*\.keystore$", re.IGNORECASE),
    re.compile(r"^id_rsa.*$", re.IGNORECASE),
    re.compile(r"^id_ed25519.*$", re.IGNORECASE),
    re.compile(r"^id_ecdsa.*$", re.IGNORECASE),
    re.compile(r"^id_dsa.*$", re.IGNORECASE),
    re.compile(r"^.*_rsa$", re.IGNORECASE),
    re.compile(r"^credentials$", re.IGNORECASE),
    re.compile(r"^.*\.env\..*$", re.IGNORECASE),
    re.compile(r"^.*\.env$", re.IGNORECASE),
    re.compile(r"^\.env$", re.IGNORECASE),
]

# Windows reserved device names
RESERVED_NAMES = {
    "CON", "PRN", "AUX", "NUL",
    "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
    "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
}


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _max_file_bytes() -> int:
    return get_settings().agent_local_folders_max_file_bytes


def _max_grants() -> int:
    return get_settings().agent_local_folders_max_grants


# ---- Path policy ------------------------------------------------------------------

def _is_windows_root(path: Path) -> bool:
    """Reject drive roots like C:\\, D:\\, etc."""
    return bool(path.anchor) and len(path.parts) <= 1


def _system_prefixes() -> list[str]:
    prefixes: list[str] = []
    if os.name != "nt":
        return ["/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/boot", "/dev", "/proc", "/sys", "/var"]
    for variable in ("SystemRoot", "windir", "ProgramFiles", "ProgramFiles(x86)", "ProgramData"):
        value = os.environ.get(variable)
        if value:
            try:
                prefixes.append(str(Path(value).resolve()).lower().rstrip("\\/"))
            except OSError:
                continue
    return prefixes


def _is_system_root(path: Path) -> bool:
    """Reject drive roots, Windows/Program Files/ProgramData, AppData, and the profile root itself.

    A normal project under C:\\Users\\<name>\\Documents is allowed; the profile root and AppData are not.
    """
    try:
        resolved = path.resolve()
    except OSError:
        return True
    if _is_windows_root(resolved):
        return True
    parts = [part.lower() for part in resolved.parts]
    if not parts:
        return True
    if os.name == "nt":
        text = str(resolved).lower().rstrip("\\/")
        if "appdata" in parts:
            # AppData is sensitive, but the OS temp folder lives under it and is a normal place
            # for development work. An explicit grant of a temp subfolder is allowed.
            temp_root = str(Path(tempfile.gettempdir()).resolve()).lower().rstrip("\\/")
            if not (text == temp_root or text.startswith(temp_root + "\\")):
                return True
        try:
            if text == str(Path.home().resolve()).lower().rstrip("\\/"):
                return True
        except OSError:
            return True
        # C:\Users itself and each profile root (C:\Users\<name>) are containers, not project folders.
        users_root = Path(f"{os.environ.get('SystemDrive', 'C:')}\\Users")
        try:
            users_root_text = str(users_root.resolve()).lower().rstrip("\\/")
            parent_text = str(resolved.parent).lower().rstrip("\\/")
            if text == users_root_text or parent_text == users_root_text:
                return True
        except OSError:
            return True
        for prefix in _system_prefixes():
            if text == prefix or text.startswith(prefix + "\\"):
                return True
        return False
    try:
        if resolved == Path.home().resolve():
            return True
    except OSError:
        return True
    text = str(resolved)
    return any(text == prefix or text.startswith(prefix + "/") for prefix in _system_prefixes())


def _has_control_chars(s: str) -> bool:
    return any(ord(c) < 32 or ord(c) == 127 for c in s)


def _has_ads(path: Path) -> bool:
    """Reject NTFS Alternate Data Streams (file:stream)."""
    return ":" in path.name and not path.drive


def _is_reserved_name(name: str) -> bool:
    base = name.split(".")[0].upper()
    return base in RESERVED_NAMES


def _is_skipped(name: str) -> bool:
    return any(pattern.search(name) for pattern in SKIP_NAME_PATTERNS)


def _is_allowed_extension(path: Path) -> bool:
    return path.suffix.lower() in ALLOWED_EXTENSIONS


def _is_link(path: Path) -> bool:
    """True for a symlink, junction, or any other reparse point."""
    try:
        if path.is_symlink():
            return True
        if hasattr(path, "is_junction") and path.is_junction():
            return True
        return bool(getattr(path.lstat(), "st_reparse_tag", 0))
    except OSError:
        return False


def _canonical_root(path: Path) -> Path:
    """Return the real, case-normalized root with no symlinks/junctions."""
    try:
        return Path(os.path.realpath(path))
    except OSError:
        return path.resolve()


def _has_link_component(path: Path) -> bool:
    """True when the path itself or any existing parent component is a symlink or junction."""
    try:
        parts = path.parts
        for index in range(1, len(parts) + 1):
            candidate = Path(*parts[:index])
            if candidate.exists() or candidate.is_symlink():
                if _is_link(candidate):
                    return True
    except OSError:
        return True
    return False


def _validate_grant_root(path: Path) -> Path:
    """Validate a user-granted folder root. Returns canonical root or raises ToolError."""
    if not path.is_absolute():
        raise ToolError("Folder path must be absolute")
    # Network shares and device paths are not local folders; only local drive paths are accepted.
    if str(path).startswith("\\\\"):
        raise ToolError("Network and device paths are not allowed")
    if _is_windows_root(path):
        raise ToolError("Drive roots are not allowed")
    if not path.exists():
        raise ToolError("Folder does not exist")
    if not path.is_dir():
        raise ToolError("Path is not a directory")
    if _has_link_component(path):
        raise ToolError("Symbolic links and junctions are not allowed")
    if _is_system_root(path):
        raise ToolError("System folders are not allowed")
    canonical = _canonical_root(path)
    if not canonical.exists() or not canonical.is_dir() or _has_link_component(canonical):
        raise ToolError("Folder cannot be resolved")
    # Re-check the resolved path so a redirected root cannot slip into a protected location.
    if _is_system_root(canonical):
        raise ToolError("System folders are not allowed")
    return canonical


def _validate_relative_path(rel_path: str) -> str:
    """Validate a relative path inside a grant. Returns normalized relative path with forward slashes."""
    if not rel_path or not rel_path.strip():
        raise ToolError("Path cannot be empty")
    p = rel_path.strip()
    # No absolute, no drive, no UNC, no '..', no leading/trailing dots/spaces, no control chars
    if os.path.isabs(p) or p.startswith("\\\\") or p.startswith("//") or (len(p) > 1 and p[1] == ":"):
        raise ToolError("Only relative paths are allowed")
    if ".." in p.split("/") or ".." in p.split("\\"):
        raise ToolError("Parent directory references are not allowed")
    if _has_control_chars(p):
        raise ToolError("Path contains invalid characters")
    if _has_ads(Path(p)):
        raise ToolError("Alternate data streams are not allowed")
    # Normalize to forward slashes and reject empty components (//, leading or trailing separators)
    raw_parts = p.replace("\\", "/").split("/")
    if any(part == "" for part in raw_parts):
        raise ToolError("Path must not contain empty components")
    parts = raw_parts
    for part in parts:
        if part.startswith(".") or part.endswith(".") or part.startswith(" ") or part.endswith(" "):
            raise ToolError("Path components cannot start or end with dots or spaces")
        if _is_reserved_name(part):
            raise ToolError(f"Reserved name not allowed: {part}")
    if not parts:
        raise ToolError("Path cannot be empty")
    return "/".join(parts)


def _resolve_within_grant(grant_root: Path, rel_path: str) -> Path:
    """Resolve a relative path under a grant root, rejecting links at every component."""
    root = grant_root.resolve()
    if not rel_path or not rel_path.strip():
        return root
    rel_path = _validate_relative_path(rel_path)
    current = root
    for part in rel_path.split("/"):
        current = current / part
        if _is_link(current):
            raise ToolError("Symbolic links and junctions are not allowed")
        try:
            info = current.lstat()
        except FileNotFoundError:
            raise ToolError("File or folder not found") from None
        except OSError:
            raise ToolError("Cannot access path") from None
        if stat.S_ISREG(info.st_mode) and info.st_nlink > 1:
            raise ToolError("Hard-linked files are not allowed")
    target = current.resolve()
    try:
        target.relative_to(root)
    except ValueError:
        raise ToolError("Path escapes the granted folder") from None
    return target


# ---- Grant management -------------------------------------------------------------

_grant_lock = threading.RLock()


def list_grants(db: Session, user: User) -> list[LocalFolderGrant]:
    return db.query(LocalFolderGrant).filter_by(user_id=user.id, active=True).order_by(LocalFolderGrant.created_at.desc()).all()


def get_grant(db: Session, user: User, grant_id: int) -> LocalFolderGrant | None:
    return db.query(LocalFolderGrant).filter_by(id=grant_id, user_id=user.id, active=True).first()


def _grant_name_taken(db: Session, user: User, name: str) -> bool:
    return db.query(LocalFolderGrant).filter_by(user_id=user.id, name=name, active=True).first() is not None


def create_grant(db: Session, user: User, name: str, path: Path) -> LocalFolderGrant:
    """Create a new folder grant after validating the path."""
    name = name.strip()
    if not name or len(name) > 160:
        raise ToolError("Grant name must be 1-160 characters")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 _.-]*", name):
        raise ToolError("Grant name may only contain letters, digits, spaces, dots, underscores, and hyphens")

    with _grant_lock:
        if _grant_name_taken(db, user, name):
            raise ToolError(f"You already have a grant named {name}")
        if db.query(LocalFolderGrant).filter_by(user_id=user.id, active=True).count() >= _max_grants():
            raise ToolError(f"Maximum of {_max_grants()} folder grants reached")

        canonical = _validate_grant_root(path)
        path_hash = hashlib.sha256(str(canonical).encode("utf-8")).hexdigest()
        if db.query(LocalFolderGrant).filter_by(user_id=user.id, path_sha256=path_hash, active=True).first():
            raise ToolError("This folder is already granted")

        # The encrypted path is bound to the row id, so flush the placeholder row first.
        grant = LocalFolderGrant(user_id=user.id, name=name, path_encrypted="", path_sha256="")
        db.add(grant)
        db.flush()
        grant.path = str(canonical)
        db.commit()
        db.refresh(grant)
        return grant


def revoke_grant(db: Session, user: User, grant_id: int) -> bool:
    """Revoke a grant (soft delete). Any pending proposal for it will fail re-validation."""
    grant = get_grant(db, user, grant_id)
    if not grant:
        return False
    grant.active = False
    grant.revoked_at = _utcnow()
    db.commit()
    return True


def get_grant_root(db: Session, user: User, grant_id: int) -> Path | None:
    grant = get_grant(db, user, grant_id)
    if not grant:
        return None
    try:
        root = Path(grant.path)
    except (OSError, RuntimeError):
        return None
    try:
        if not root.is_absolute() or not root.exists() or not root.is_dir() or _is_link(root):
            return None
        if _is_system_root(root):
            return None
        return root.resolve()
    except OSError:
        return None


# ---- Listing ----------------------------------------------------------------------

@dataclass
class ListEntry:
    name: str
    rel_path: str
    is_dir: bool
    size_bytes: int | None
    modified_at: float | None


def list_folder(db: Session, user: User, grant_id: int, rel_path: str = "") -> list[ListEntry]:
    """List a directory within a grant. Bounded entries; links and skipped names are omitted."""
    grant_root = get_grant_root(db, user, grant_id)
    if not grant_root:
        raise ToolError("Grant not found or revoked")
    target = _resolve_within_grant(grant_root, rel_path)
    if not target.exists() or not target.is_dir():
        raise ToolError("Directory not found")

    entries: list[ListEntry] = []
    try:
        for item in sorted(target.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower())):
            if len(entries) >= MAX_LIST_ENTRIES:
                break
            if _is_skipped(item.name) or _is_link(item):
                continue
            try:
                info = item.lstat()
                if stat.S_ISREG(info.st_mode) and info.st_nlink > 1:
                    continue
                entries.append(ListEntry(
                    name=item.name,
                    rel_path=f"{rel_path.rstrip('/')}/{item.name}" if rel_path else item.name,
                    is_dir=stat.S_ISDIR(info.st_mode),
                    size_bytes=info.st_size if stat.S_ISREG(info.st_mode) else None,
                    modified_at=info.st_mtime,
                ))
            except OSError:
                continue
    except OSError:
        raise ToolError("Cannot list directory") from None
    return entries


# ---- Search -----------------------------------------------------------------------

@dataclass
class SearchHit:
    rel_path: str
    line: int
    excerpt: str


def search_files(db: Session, user: User, grant_id: int, query: str, limit: int = 10) -> list[SearchHit]:
    """Literal substring search within granted files. Bounded files and bytes scanned."""
    grant_root = get_grant_root(db, user, grant_id)
    if not grant_root:
        raise ToolError("Grant not found or revoked")
    query = query.strip()
    if not query:
        raise ToolError("Query cannot be empty")
    if len(query) > 500:
        raise ToolError("Query too long")

    needle = query.lower()
    hits: list[SearchHit] = []
    files_scanned = 0
    dirs_visited = 0
    bytes_scanned = 0
    per_file_limit = _max_file_bytes()

    def walk(dir_path: Path, rel_prefix: str = "") -> None:
        nonlocal files_scanned, dirs_visited, bytes_scanned
        if len(hits) >= limit or files_scanned >= MAX_SEARCH_FILES or dirs_visited >= MAX_SEARCH_DIRS or bytes_scanned >= MAX_SEARCH_BYTES:
            return
        dirs_visited += 1
        try:
            items = sorted(dir_path.iterdir(), key=lambda p: p.name.lower())
        except OSError:
            return
        for item in items:
            if len(hits) >= limit or files_scanned >= MAX_SEARCH_FILES or dirs_visited >= MAX_SEARCH_DIRS or bytes_scanned >= MAX_SEARCH_BYTES:
                break
            if _is_skipped(item.name) or _is_link(item):
                continue
            rel = f"{rel_prefix}/{item.name}" if rel_prefix else item.name
            try:
                if item.is_dir():
                    walk(item, rel)
                    continue
                if not item.is_file() or not _is_allowed_extension(item):
                    continue
                info = item.lstat()
                if info.st_nlink > 1:
                    continue
                size = info.st_size
                if size > per_file_limit or size > MAX_READ_BYTES:
                    continue
                files_scanned += 1
                bytes_scanned += size
                if bytes_scanned > MAX_SEARCH_BYTES:
                    break
                _, text, _, _ = _read_source(item)
            except (OSError, UnicodeDecodeError, ToolError):
                continue
            text = _normalize_newlines(text)
            for number, line in enumerate(text.splitlines(), 1):
                if needle in line.lower():
                    start = max(0, line.lower().find(needle) - 40)
                    end = min(len(line), start + len(query) + 80)
                    hits.append(SearchHit(rel_path=rel, line=number, excerpt=line[start:end]))
                    if len(hits) >= limit:
                        break

    walk(grant_root)
    return hits


# ---- Reading ----------------------------------------------------------------------

@dataclass
class FileContent:
    rel_path: str
    content: str
    encoding: str
    line_count: int
    truncated: bool
    start_line: int
    end_line: int


def _read_source(target: Path) -> tuple[bytes, str, str, bool]:
    """Read a UTF-8 text file without newline translation.

    Returns (raw bytes, decoded text, newline style, has BOM). Binary and oversized files are refused.
    """
    limit = _max_file_bytes()
    try:
        size = target.stat().st_size
    except OSError:
        raise ToolError("Cannot read file") from None
    if size > limit:
        raise ToolError(f"File is too large to read (the limit is {limit} bytes)")
    try:
        data = target.read_bytes()
    except OSError:
        raise ToolError("Cannot read file") from None
    bom = data.startswith(b"\xef\xbb\xbf")
    body = data[3:] if bom else data
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        raise ToolError("File is not valid UTF-8") from None
    if "\x00" in text:
        raise ToolError("File appears to be binary")
    newline = "\r\n" if "\r\n" in text else "\n"
    return data, text, newline, bom


def _normalize_newlines(text: str) -> str:
    return text.replace("\r\n", "\n")


def _encode_result(text: str, newline: str, bom: bool) -> bytes:
    if newline == "\r\n":
        text = text.replace("\n", "\r\n")
    body = text.encode("utf-8")
    return (b"\xef\xbb\xbf" + body) if bom else body


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _truncate_utf8(raw: bytes, limit: int) -> str:
    """Slice UTF-8 bytes at or below `limit` without splitting a multi-byte character."""
    if len(raw) <= limit:
        return raw.decode("utf-8")
    end = limit
    while end > 0 and (raw[end] & 0xC0) == 0x80:
        end -= 1
    return raw[:end].decode("utf-8")


def read_file(db: Session, user: User, grant_id: int, rel_path: str, start_line: int = 1, end_line: int | None = None) -> FileContent:
    """Read a bounded window (1-indexed lines). Returns UTF-8 text with LF newlines, never binary."""
    grant_root = get_grant_root(db, user, grant_id)
    if not grant_root:
        raise ToolError("Grant not found or revoked")
    normalized_rel = _validate_relative_path(rel_path)
    target = _resolve_within_grant(grant_root, normalized_rel)
    if not target.exists() or not target.is_file():
        raise ToolError("File not found")
    if not _is_allowed_extension(target):
        raise ToolError("File type not allowed")

    _, text, _, _ = _read_source(target)
    lines = _normalize_newlines(text).splitlines(keepends=True)
    total_lines = len(lines)
    if total_lines == 0:
        if start_line > 1:
            raise ToolError("Start line beyond end of file")
        return FileContent(
            rel_path=normalized_rel,
            content="",
            encoding="utf-8",
            line_count=0,
            truncated=False,
            start_line=1,
            end_line=0,
        )
    start = max(1, start_line) - 1
    if start >= total_lines:
        raise ToolError("Start line beyond end of file")
    if end_line is None:
        end = min(total_lines, start + MAX_READ_LINES)
    else:
        end = min(total_lines, end_line)
    if start >= end:
        raise ToolError("Invalid line range")

    window = lines[start:end]
    collected: list[str] = []
    byte_count = 0
    byte_truncated = False
    for line in window:
        line_bytes = line.encode("utf-8")
        if byte_count + len(line_bytes) > MAX_READ_BYTES:
            if not collected:
                collected.append(_truncate_utf8(line_bytes, MAX_READ_BYTES))
            byte_truncated = True
            break
        collected.append(line)
        byte_count += len(line_bytes)

    content = "".join(collected)
    actual_end = start + len(collected)
    truncated = byte_truncated or start > 0 or actual_end < total_lines
    return FileContent(
        rel_path=normalized_rel,
        content=content,
        encoding="utf-8",
        line_count=total_lines,
        truncated=truncated,
        start_line=start + 1,
        end_line=actual_end,
    )


# ---- Writing (edit proposals) -----------------------------------------------------

_write_lock = threading.RLock()


def _atomic_write(target: Path, data: bytes) -> None:
    """Write bytes to a temp file in the same directory, fsync, then atomically replace."""
    try:
        mode = stat.S_IMODE(target.stat().st_mode)
    except OSError:
        mode = None
    temp: Path | None = None
    try:
        descriptor, temp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent))
        temp = Path(temp_name)
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        if mode is not None:
            os.chmod(temp, mode)
        os.replace(temp, target)
        temp = None
    except OSError:
        raise ToolError("Could not write the file") from None
    finally:
        if temp is not None:
            try:
                temp.unlink(missing_ok=True)
            except OSError:
                pass


def _prepare(db: Session, user: User, grant_id: int, rel_path: str, edits: list[dict]) -> tuple[str, str, str, str, bytes, bytes, str]:
    """Shared validation for preview and apply. Returns hashes, diff, text and encoded bytes."""
    grant_root = get_grant_root(db, user, grant_id)
    if not grant_root:
        raise ToolError("Grant not found or revoked")
    target = _resolve_within_grant(grant_root, rel_path)
    if not target.exists() or not target.is_file():
        raise ToolError("File not found")
    if not _is_allowed_extension(target):
        raise ToolError("File type not allowed")

    raw, text, newline, bom = _read_source(target)
    normalized = _normalize_newlines(text)
    from .text_edits import apply_edits, generate_diff

    try:
        new_normalized = apply_edits(normalized, edits, _max_file_bytes())
    except ToolError:
        raise
    except Exception as exc:
        raise ToolError(f"Edit application failed: {exc}") from exc

    base_sha256 = _sha256_bytes(raw)
    new_bytes = _encode_result(new_normalized, newline, bom)
    if len(new_bytes) > _max_file_bytes():
        raise ToolError(f"Resulting file exceeds the {_max_file_bytes()} byte limit")
    result_sha256 = _sha256_bytes(new_bytes)
    if base_sha256 == result_sha256:
        raise ToolError("Edits produced no changes")
    diff = generate_diff(normalized, new_normalized, rel_path, MAX_DIFF_LINES)
    new_text = new_normalized if newline == "\n" else new_normalized.replace("\n", newline)
    return base_sha256, result_sha256, diff, new_text, raw, new_bytes, newline


def prepare_edit_proposal(
    db: Session,
    user: User,
    grant_id: int,
    rel_path: str,
    edits: list[dict],
) -> tuple[str, str, str, str]:
    """Preview an edit proposal without applying. Returns (base_sha256, result_sha256, diff, new_content)."""
    base_sha256, result_sha256, diff, new_text, _, _, _ = _prepare(db, user, grant_id, rel_path, edits)
    return base_sha256, result_sha256, diff, new_text


def apply_file_edits(
    db: Session,
    user: User,
    grant_id: int,
    rel_path: str,
    edits: list[dict],
    base_sha256: str,
    nonce: str,
    *,
    expected_result_sha256: str | None = None,
) -> tuple[str, str, str]:
    """Apply edits to a file under a grant. Returns (result_sha256, diff, new_content).

    The base hash must match the bytes the person saw, the one-time nonce is burned before
    anything is written, and the replacement is atomic.
    """
    nonce_hash = hashlib.sha256(nonce.encode("utf-8")).hexdigest()

    with _write_lock:
        if db.query(ApprovalNonce).filter_by(nonce_hash=nonce_hash).first():
            raise ToolError("This approval has already been used")

        grant_root = get_grant_root(db, user, grant_id)
        if not grant_root:
            raise ToolError("Grant not found or revoked")
        target = _resolve_within_grant(grant_root, rel_path)
        if not target.exists() or not target.is_file():
            raise ToolError("File not found")
        if not _is_allowed_extension(target):
            raise ToolError("File type not allowed")

        # Check staleness before applying edits, so a changed file reports a clean conflict.
        current_raw, _, _, _ = _read_source(target)
        if _sha256_bytes(current_raw) != base_sha256:
            raise ToolError("File has changed since the proposal was made. Ask the assistant again.")

        base_now, result_now, diff, new_text, _, new_bytes, _ = _prepare(db, user, grant_id, rel_path, edits)
        if base_now != base_sha256:
            raise ToolError("File has changed since the proposal was made. Ask the assistant again.")
        if expected_result_sha256 is not None and result_now != expected_result_sha256:
            raise ToolError("The edit result does not match what was approved. Ask the assistant again.")

        # Burn the nonce first: if the write fails, the person asks again rather than replaying it.
        db.add(ApprovalNonce(nonce_hash=nonce_hash, user_id=user.id, tool="edit_file", consumed_at=_utcnow()))
        try:
            db.commit()
        except IntegrityError:
            db.rollback()
            raise ToolError("This approval has already been used") from None

        _atomic_write(target, new_bytes)
        return result_now, diff, new_text
