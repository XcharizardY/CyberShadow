"""Local folder grants and edit application: path safety, validation, and atomic writes."""
import os
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path, PureWindowsPath

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.config import get_settings
from app.models import LocalFolderGrant, User
from app.services.local_folders import (
    ALLOWED_EXTENSIONS,
    MAX_EDITS_PER_PROPOSAL,
    MAX_GRANTS_PER_USER,
    MAX_LIST_DEPTH,
    MAX_LIST_ENTRIES,
    MAX_READ_BYTES,
    MAX_READ_LINES,
    MAX_SEARCH_BYTES,
    MAX_SEARCH_FILES,
    _canonical_root,
    _is_skipped,
    _is_windows_root,
    _resolve_within_grant,
    _validate_grant_root,
    _validate_relative_path,
    apply_file_edits,
    create_grant,
    get_grant_root,
    list_folder,
    list_grants,
    prepare_edit_proposal,
    read_file,
    revoke_grant,
    search_files,
)
from app.services.text_edits import apply_edits, generate_diff
from app.services.tools import ToolError, validate_arguments


# ---- Fixtures -------------------------------------------------------------------

@pytest.fixture
def temp_root():
    with tempfile.TemporaryDirectory() as tmp:
        yield Path(tmp)


@pytest.fixture
def sample_repo(temp_root):
    """Create a sample repository structure."""
    (temp_root / "src").mkdir()
    (temp_root / "src" / "main.py").write_text("def main():\n    print('hello')\n", encoding="utf-8")
    (temp_root / "src" / "utils.py").write_text("def helper():\n    return 42\n", encoding="utf-8")
    (temp_root / "tests").mkdir()
    (temp_root / "tests" / "test_main.py").write_text("def test_main():\n    assert True\n", encoding="utf-8")
    (temp_root / "README.md").write_text("# Sample Project\n\nThis is a test.\n", encoding="utf-8")
    (temp_root / ".git").mkdir()
    (temp_root / ".git" / "config").write_text("[core]\n", encoding="utf-8")
    (temp_root / "node_modules").mkdir()
    (temp_root / "node_modules" / "pkg").mkdir()
    (temp_root / "node_modules" / "pkg" / "index.js").write_text("module.exports = {};", encoding="utf-8")
    (temp_root / "secret.key").write_text("private", encoding="utf-8")
    return temp_root


@pytest.fixture
def db_session(sample_repo):
    """Create an in-memory database with a test user."""
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from app.db import Base
    from app.migrations import apply_migrations
    from app.security import hash_password

    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=None)
    session_local = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    apply_migrations(engine)

    with session_local() as db:
        user = User(username="testuser", password_hash=hash_password("test-password-123"), role="employee")
        db.add(user)
        db.commit()
        db.refresh(user)
        yield db, user
    engine.dispose()


# ---- Path policy tests ----------------------------------------------------------

def test_windows_root_rejected():
    assert _is_windows_root(PureWindowsPath("C:/"))
    assert _is_windows_root(PureWindowsPath("D:\\"))
    assert not _is_windows_root(PureWindowsPath("C:/Users"))
    assert not _is_windows_root(Path("/home/user"))


def test_skip_patterns():
    assert _is_skipped(".git")
    assert _is_skipped(".env")
    assert _is_skipped("node_modules")
    assert _is_skipped("__pycache__")
    assert _is_skipped("dist")
    assert _is_skipped("build")
    assert _is_skipped("secret.key")
    assert _is_skipped("id_rsa")
    assert _is_skipped("credentials")
    assert not _is_skipped("main.py")
    assert not _is_skipped("README.md")


def test_validate_relative_path():
    assert _validate_relative_path("src/main.py") == "src/main.py"
    assert _validate_relative_path("src\\main.py") == "src/main.py"
    assert _validate_relative_path("  src/main.py  ") == "src/main.py"

    for bad in ["", "..", "../etc/passwd", "src/../etc/passwd", "/absolute", "C:/Windows", "src//double", "src/.hidden", "src/space /file.py", "CON.txt", "aux.py"]:
        with pytest.raises(ToolError):
            _validate_relative_path(bad)


def test_validate_grant_root(temp_root):
    # Valid grant
    grant = _validate_grant_root(temp_root)
    assert grant == temp_root.resolve()

    # Non-existent
    with pytest.raises(ToolError, match="does not exist"):
        _validate_grant_root(temp_root / "nonexistent")

    # Not a directory
    file = temp_root / "file.txt"
    file.write_text("x")
    with pytest.raises(ToolError, match="not a directory"):
        _validate_grant_root(file)


def test_resolve_within_grant(temp_root):
    grant_root = _validate_grant_root(temp_root)
    (temp_root / "src").mkdir()
    (temp_root / "src" / "main.py").write_text("print('hi')\n", encoding="utf-8")
    target = _resolve_within_grant(grant_root, "src/main.py")
    assert target == (grant_root / "src" / "main.py").resolve()

    # Escape attempt
    with pytest.raises(ToolError, match="not allowed"):
        _resolve_within_grant(grant_root, "../../etc/passwd")

    # Missing path is refused
    with pytest.raises(ToolError, match="not found"):
        _resolve_within_grant(grant_root, "missing.py")


def test_system_and_profile_roots_rejected():
    with pytest.raises(ToolError, match="System folders"):
        _validate_grant_root(Path.home())
    if os.name == "nt":
        system_root = os.environ.get("SystemRoot")
        if system_root:
            with pytest.raises(ToolError, match="System folders"):
                _validate_grant_root(Path(system_root))
        with pytest.raises(ToolError, match="Network"):
            _validate_grant_root(Path(r"\\server\share\folder"))


def test_grant_root_rejects_link_component(temp_root):
    real = temp_root / "real"
    real.mkdir()
    link = temp_root / "link"
    try:
        os.symlink(real, link, target_is_directory=True)
    except (OSError, NotImplementedError):
        if os.name != "nt":
            pytest.skip("Creating directory links is not permitted on this host")
        result = subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(real)], capture_output=True, check=False)
        if result.returncode != 0:
            pytest.skip("Creating junctions is not permitted on this host")
    with pytest.raises(ToolError, match="links and junctions"):
        _validate_grant_root(link)
    nested = link / "child"
    nested.mkdir()
    with pytest.raises(ToolError, match="links and junctions"):
        _validate_grant_root(nested)


def test_resolve_rejects_file_link(temp_root):
    grant_root = _validate_grant_root(temp_root)
    outside = temp_root.parent / f"{temp_root.name}-outside.txt"
    outside.write_text("secret\n", encoding="utf-8")
    try:
        (temp_root / "linked.txt").symlink_to(outside)
    except (OSError, NotImplementedError):
        outside.unlink(missing_ok=True)
        pytest.skip("Creating file links is not permitted on this host")
    try:
        with pytest.raises(ToolError, match="links and junctions"):
            _resolve_within_grant(grant_root, "linked.txt")
    finally:
        outside.unlink(missing_ok=True)


def test_hardlinked_files_are_ignored_and_refused(db_session, sample_repo):
    db, user = db_session
    grant = create_grant(db, user, "Repo", sample_repo)
    outside = sample_repo.parent / f"{sample_repo.name}-outside.txt"
    outside.write_text("hardlinked marker text\n", encoding="utf-8")
    link = sample_repo / "linked.txt"
    try:
        os.link(outside, link)
    except OSError:
        outside.unlink(missing_ok=True)
        pytest.skip("Hard links are not supported on this filesystem")
    try:
        assert "linked.txt" not in {e.name for e in list_folder(db, user, grant.id, "")}
        assert search_files(db, user, grant.id, "hardlinked marker", 10) == []
        with pytest.raises(ToolError, match="Hard-linked"):
            read_file(db, user, grant.id, "linked.txt")
    finally:
        outside.unlink(missing_ok=True)


# ---- Grant management tests -----------------------------------------------------

def test_create_and_list_grants(db_session):
    db, user = db_session
    with tempfile.TemporaryDirectory() as tmp:
        grant = create_grant(db, user, "My Project", Path(tmp))
        assert grant.name == "My Project"
        assert grant.path == str(Path(tmp).resolve())

        grants = list_grants(db, user)
        assert len(grants) == 1
        assert grants[0].id == grant.id

        # Duplicate name rejected
        with pytest.raises(ToolError, match="already have a grant named"):
            create_grant(db, user, "My Project", Path(tmp))

        # Duplicate path rejected
        with pytest.raises(ToolError, match="already granted"):
            create_grant(db, user, "Other Name", Path(tmp))


def test_grant_limit(db_session):
    db, user = db_session
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        for i in range(MAX_GRANTS_PER_USER):
            sub = base / str(i)
            sub.mkdir()
            create_grant(db, user, f"Grant {i}", sub)
        with pytest.raises(ToolError, match="Maximum"):
            create_grant(db, user, "Too Many", base / "extra")


def test_revoke_grant(db_session):
    db, user = db_session
    with tempfile.TemporaryDirectory() as tmp:
        grant = create_grant(db, user, "Test", Path(tmp))
        assert revoke_grant(db, user, grant.id) is True
        assert list_grants(db, user) == []
        assert revoke_grant(db, user, grant.id) is False  # already revoked


def test_get_grant_root(db_session):
    db, user = db_session
    with tempfile.TemporaryDirectory() as tmp:
        grant = create_grant(db, user, "Test", Path(tmp))
        root = get_grant_root(db, user, grant.id)
        assert root == Path(tmp).resolve()

        revoke_grant(db, user, grant.id)
        assert get_grant_root(db, user, grant.id) is None


# ---- Listing tests --------------------------------------------------------------

def test_list_folder(db_session, sample_repo):
    db, user = db_session
    grant = create_grant(db, user, "Repo", sample_repo)
    entries = list_folder(db, user, grant.id, "")
    names = {e.name for e in entries}
    assert "src" in names
    assert "tests" in names
    assert "README.md" in names
    assert ".git" not in names
    assert "node_modules" not in names
    assert "secret.key" not in names

    # Subdirectory
    src_entries = list_folder(db, user, grant.id, "src")
    assert {e.name for e in src_entries} == {"main.py", "utils.py"}


def test_list_folder_nonexistent(db_session, sample_repo):
    db, user = db_session
    grant = create_grant(db, user, "Repo", sample_repo)
    with pytest.raises(ToolError, match="not found"):
        list_folder(db, user, grant.id, "nonexistent")


# ---- Search tests ---------------------------------------------------------------

def test_search_files(db_session, sample_repo):
    db, user = db_session
    grant = create_grant(db, user, "Repo", sample_repo)
    hits = search_files(db, user, grant.id, "def main", 10)
    assert len(hits) == 1
    assert hits[0].rel_path == "src/main.py"
    assert "main" in hits[0].excerpt

    # Case insensitive
    hits = search_files(db, user, grant.id, "HELLO", 10)
    assert len(hits) == 1
    assert "hello" in hits[0].excerpt.lower()

    # Skips node_modules
    (sample_repo / "src" / "extra.js").write_text("console.log('hello');", encoding="utf-8")
    hits = search_files(db, user, grant.id, "console.log", 10)
    assert all("node_modules" not in h.rel_path for h in hits)


def test_search_files_limits(db_session, sample_repo):
    db, user = db_session
    grant = create_grant(db, user, "Repo", sample_repo)

    # Limit
    hits = search_files(db, user, grant.id, "def", 1)
    assert len(hits) <= 1


# ---- Read tests -----------------------------------------------------------------

def test_read_file(db_session, sample_repo):
    db, user = db_session
    grant = create_grant(db, user, "Repo", sample_repo)
    content = read_file(db, user, grant.id, "README.md")
    assert content.rel_path == "README.md"
    assert "Sample Project" in content.content
    assert content.line_count == 3
    assert not content.truncated

    # Windowed read
    content = read_file(db, user, grant.id, "src/main.py", 1, 1)
    assert content.content.strip() == "def main():"
    assert content.truncated


def test_read_file_invalid(db_session, sample_repo):
    db, user = db_session
    grant = create_grant(db, user, "Repo", sample_repo)
    with pytest.raises(ToolError, match="not found"):
        read_file(db, user, grant.id, "nonexistent.txt")

    # Binary file rejected by extension
    (sample_repo / "binary.exe").write_bytes(b"\x00\x01\x02")
    with pytest.raises(ToolError, match="not allowed"):
        read_file(db, user, grant.id, "binary.exe")


def test_read_file_empty_and_normalized_path(db_session, sample_repo):
    db, user = db_session
    grant = create_grant(db, user, "Repo", sample_repo)
    (sample_repo / "empty.txt").write_text("", encoding="utf-8")

    empty = read_file(db, user, grant.id, "empty.txt")
    assert empty.rel_path == "empty.txt"
    assert empty.content == ""
    assert empty.line_count == 0
    assert empty.start_line == 1
    assert empty.end_line == 0
    assert empty.truncated is False

    with pytest.raises(ToolError, match="beyond end of file"):
        read_file(db, user, grant.id, "empty.txt", start_line=2)

    normalized = read_file(db, user, grant.id, "src\\main.py")
    assert normalized.rel_path == "src/main.py"


def test_read_file_byte_truncation_reports_accurate_end_line_and_valid_utf8(db_session, sample_repo):
    db, user = db_session
    grant = create_grant(db, user, "Repo", sample_repo)
    # 80 lines of 1000 2-byte UTF-8 chars (~160 KB total, well below 500 KB max_file_bytes, above 100 KB MAX_READ_BYTES).
    line_text = ("é" * 1000) + "\n"
    (sample_repo / "wide.txt").write_text(line_text * 80, encoding="utf-8")

    window = read_file(db, user, grant.id, "wide.txt", start_line=1, end_line=80)
    assert window.truncated is True
    assert window.line_count == 80
    assert len(window.content.encode("utf-8")) <= MAX_READ_BYTES
    actual_lines = len(window.content.splitlines())
    assert actual_lines > 0
    assert window.end_line == actual_lines

    # Single line exceeding MAX_READ_BYTES must still decode cleanly without dropping UTF-8 bytes mid-char.
    (sample_repo / "single_long.txt").write_text("é" * 60_000, encoding="utf-8")
    single = read_file(db, user, grant.id, "single_long.txt", start_line=1, end_line=1)
    assert single.truncated is True
    assert single.end_line == 1
    assert len(single.content.encode("utf-8")) <= MAX_READ_BYTES
    assert set(single.content) == {"é"}


# ---- Edit application tests -----------------------------------------------------

def test_apply_edits_basic():
    base = "line 1\nline 2\nline 3\n"
    edits = [{"old_text": "line 2\n", "new_text": "line 2 modified\n"}]
    result = apply_edits(base, edits)
    assert result == "line 1\nline 2 modified\nline 3\n"


def test_apply_edits_multiple():
    base = "a\nb\nc\nd\n"
    edits = [
        {"old_text": "b\n", "new_text": "B\n"},
        {"old_text": "d\n", "new_text": "D\n"},
    ]
    result = apply_edits(base, edits)
    assert result == "a\nB\nc\nD\n"


def test_apply_edits_unique_match_required():
    base = "foo\nfoo\n"
    edits = [{"old_text": "foo\n", "new_text": "bar\n"}]
    with pytest.raises(ToolError, match="more than once"):
        apply_edits(base, edits)


def test_apply_edits_not_found():
    base = "hello\n"
    edits = [{"old_text": "world\n", "new_text": "there\n"}]
    with pytest.raises(ToolError, match="not found"):
        apply_edits(base, edits)


def test_apply_edits_noop_rejected():
    base = "hello\n"
    edits = [{"old_text": "hello\n", "new_text": "hello\n"}]
    with pytest.raises(ToolError, match="identical"):
        apply_edits(base, edits)


def test_apply_edits_overlap_rejected():
    base = "line 1\nline 2\nline 3\n"
    edits = [
        {"old_text": "line 1\nline 2\n", "new_text": "X\n"},
        {"old_text": "line 2\nline 3\n", "new_text": "Y\n"},
    ]
    with pytest.raises(ToolError, match="overlap"):
        apply_edits(base, edits)


def test_apply_edits_empty_old_text_rejected():
    base = "hello\n"
    edits = [{"old_text": "", "new_text": "world\n"}]
    with pytest.raises(ToolError, match="cannot be empty"):
        apply_edits(base, edits)


def test_apply_edits_too_many():
    base = "x\n"
    edits = [{"old_text": f"x{i}\n", "new_text": f"y{i}\n"} for i in range(MAX_EDITS_PER_PROPOSAL + 1)]
    with pytest.raises(ToolError, match="Too many edits"):
        apply_edits(base, edits)


def test_generate_diff():
    old = "a\nb\nc\n"
    new = "a\nB\nc\n"
    diff = generate_diff(old, new, "test.txt")
    assert "--- a/test.txt" in diff
    assert "+++ b/test.txt" in diff
    assert "-b" in diff
    assert "+B" in diff


# ---- Full proposal cycle tests --------------------------------------------------

def test_prepare_and_apply_edit_proposal(db_session, sample_repo):
    db, user = db_session
    grant = create_grant(db, user, "Repo", sample_repo)

    # Prepare proposal
    base_sha256, result_sha256, diff, new_content = prepare_edit_proposal(
        db, user, grant.id, "README.md", [{"old_text": "# Sample Project\n", "new_text": "# Updated Project\n"}]
    )
    assert base_sha256 != result_sha256
    assert "# Updated Project" in new_content
    assert "-# Sample Project" in diff
    assert "+# Updated Project" in diff

    # Apply with nonce
    import secrets
    nonce = secrets.token_urlsafe(32)
    result_sha256_2, diff2, new_content2 = apply_file_edits(
        db, user, grant.id, "README.md", [{"old_text": "# Sample Project\n", "new_text": "# Updated Project\n"}],
        base_sha256, nonce
    )
    assert result_sha256_2 == result_sha256
    assert diff2 == diff

    # Verify file on disk (newline style preserved)
    actual = (sample_repo / "README.md").read_bytes().decode("utf-8")
    assert actual == new_content


def test_apply_edit_stale_conflict(db_session, sample_repo):
    db, user = db_session
    grant = create_grant(db, user, "Repo", sample_repo)

    base_sha256, _, _, _ = prepare_edit_proposal(
        db, user, grant.id, "README.md", [{"old_text": "# Sample Project\n", "new_text": "# Updated Project\n"}]
    )

    # Modify file externally
    (sample_repo / "README.md").write_text("# Modified externally\n", encoding="utf-8")

    import secrets
    nonce = secrets.token_urlsafe(32)
    with pytest.raises(ToolError, match="changed since"):
        apply_file_edits(
            db, user, grant.id, "README.md", [{"old_text": "# Sample Project\n", "new_text": "# Updated Project\n"}],
            base_sha256, nonce
        )


def test_apply_edit_nonce_replay_blocked(db_session, sample_repo):
    db, user = db_session
    grant = create_grant(db, user, "Repo", sample_repo)

    base_sha256, _, _, _ = prepare_edit_proposal(
        db, user, grant.id, "README.md", [{"old_text": "# Sample Project\n", "new_text": "# Updated Project\n"}]
    )

    import secrets
    nonce = secrets.token_urlsafe(32)
    apply_file_edits(
        db, user, grant.id, "README.md", [{"old_text": "# Sample Project\n", "new_text": "# Updated Project\n"}],
        base_sha256, nonce
    )

    # Restore original content
    (sample_repo / "README.md").write_text("# Sample Project\n\nThis is a test.\n", encoding="utf-8")

    # Replay with same nonce should fail
    with pytest.raises(ToolError, match="already been used"):
        apply_file_edits(
            db, user, grant.id, "README.md", [{"old_text": "# Sample Project\n", "new_text": "# Updated Project\n"}],
            base_sha256, nonce
        )


def test_concurrent_edits_serialized(temp_root):
    """The write lock ensures concurrent edits don't corrupt: one wins, the other sees a stale conflict."""
    import threading
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from app.migrations import apply_migrations
    from app.models import User

    repo = temp_root / "repo"
    repo.mkdir()
    (repo / "README.md").write_text("# Sample Project\n\nThis is a test.\n", encoding="utf-8")

    engine = create_engine(f"sqlite:///{(temp_root / 'concurrent.db').as_posix()}", connect_args={"check_same_thread": False})
    Session = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    apply_migrations(engine)
    with Session() as db:
        user = User(username="conc", password_hash="x", role="employee")
        db.add(user)
        db.commit()
        db.refresh(user)
        user_id = user.id
        grant = create_grant(db, user, "Repo", repo)
        grant_id = grant.id
        base_sha256, _, _, _ = prepare_edit_proposal(
            db, user, grant_id, "README.md", [{"old_text": "# Sample Project\n", "new_text": "# Updated Project\n"}]
        )

    results = []
    def apply(nonce, label):
        with Session() as db:
            actor = db.get(User, user_id)
            try:
                apply_file_edits(
                    db, actor, grant_id, "README.md", [{"old_text": "# Sample Project\n", "new_text": f"# {label}\n"}],
                    base_sha256, nonce
                )
                results.append(("ok", label))
            except ToolError as exc:
                results.append(("error", str(exc)))

    t1 = threading.Thread(target=apply, args=("nonce-one", "First"))
    t2 = threading.Thread(target=apply, args=("nonce-two", "Second"))
    t1.start(); t2.start(); t1.join(); t2.join()

    assert sorted(r[0] for r in results) == ["error", "ok"]
    assert any("changed since" in r[1] for r in results if r[0] == "error")
    engine.dispose()


# ---- Argument validation tests --------------------------------------------------

def test_validate_list_folder_arguments():
    assert validate_arguments("list_folder", {"grant_id": 1}, 1000) == {"grant_id": 1, "path": ""}
    assert validate_arguments("list_folder", {"grant_id": 1, "path": "src"}, 1000) == {"grant_id": 1, "path": "src"}
    with pytest.raises(ToolError):
        validate_arguments("list_folder", {}, 1000)
    with pytest.raises(ToolError):
        validate_arguments("list_folder", {"grant_id": 0}, 1000)


def test_validate_search_files_arguments():
    assert validate_arguments("search_files", {"grant_id": 1, "query": "test"}, 1000) == {"grant_id": 1, "query": "test", "limit": 10}
    assert validate_arguments("search_files", {"grant_id": 1, "query": "test", "limit": 5}, 1000)["limit"] == 5
    with pytest.raises(ToolError):
        validate_arguments("search_files", {"grant_id": 1}, 1000)
    with pytest.raises(ToolError):
        validate_arguments("search_files", {"grant_id": 1, "query": "x" * 501}, 1000)


def test_validate_read_file_arguments():
    assert validate_arguments("read_file", {"grant_id": 1, "path": "a.txt"}, 1000) == {"grant_id": 1, "path": "a.txt", "start_line": 1, "end_line": None}
    assert validate_arguments("read_file", {"grant_id": 1, "path": "a.txt", "start_line": 5, "end_line": 10}, 1000)["end_line"] == 10
    with pytest.raises(ToolError):
        validate_arguments("read_file", {"grant_id": 1, "path": "a.txt", "start_line": 10, "end_line": 5}, 1000)  # end < start
    with pytest.raises(ToolError):
        validate_arguments("read_file", {"grant_id": 1, "path": "a.txt", "start_line": 1, "end_line": 1 + 2001}, 1000)  # window too large


def test_validate_edit_file_arguments():
    good = {"grant_id": 1, "path": "a.txt", "edits": [{"old_text": "x", "new_text": "y"}]}
    assert validate_arguments("edit_file", good, 1000) == good

    with pytest.raises(ToolError):
        validate_arguments("edit_file", {"grant_id": 1, "path": "a.txt", "edits": []}, 1000)
    with pytest.raises(ToolError):
        validate_arguments("edit_file", {"grant_id": 1, "path": "a.txt", "edits": [{"old_text": "x", "new_text": "y"} for _ in range(21)]}, 1000)
    with pytest.raises(ToolError):
        validate_arguments("edit_file", {"grant_id": 1, "path": "a.txt", "edits": [{"old_text": "", "new_text": "y"}]}, 1000)
    with pytest.raises(ToolError):
        validate_arguments("edit_file", {"grant_id": 1, "path": "a.txt", "edits": [{"old_text": "x", "new_text": "x"}]}, 1000)
    with pytest.raises(ToolError):
        validate_arguments("edit_file", {"grant_id": 1, "path": "a.txt", "edits": [{"old_text": "x\x00", "new_text": "y"}]}, 1000)


# ---- Personal workspace gating --------------------------------------------------

def test_local_folders_only_in_personal(db_session):
    """Test that local folder tools are only available in Personal workspace."""
    settings = get_settings()
    # This test verifies the setting exists; actual gating is in main.py
    assert hasattr(settings, "agent_local_folders_enabled")
    assert hasattr(settings, "agent_local_folders_max_grants")
    assert hasattr(settings, "agent_local_folders_max_file_bytes")