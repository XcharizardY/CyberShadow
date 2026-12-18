"""A missing on-disk database is an explicit provisioning decision, never an accidental first boot."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest
from sqlalchemy.engine import make_url

from app.db import PROJECT_ROOT, resolve_database_url

BACKEND = PROJECT_ROOT / "backend"


def _environment(database: Path) -> dict[str, str]:
    env = {key: value for key, value in os.environ.items() if not key.startswith("CYBERSHADOW_")}
    env.update(
        {
            "CYBERSHADOW_DATABASE_URL": "sqlite:///" + database.resolve().as_posix(),
            "CYBERSHADOW_JWT_SECRET": "test-only-secret-" + "x" * 32,
            "PYTHONPATH": str(BACKEND),
        }
    )
    return env


def test_missing_database_fails_without_creating_a_file(tmp_path):
    database = tmp_path / "missing" / "cybershadow.db"
    with pytest.raises(RuntimeError, match="Refusing to create a new empty database"):
        resolve_database_url("sqlite:///" + database.as_posix())
    assert not database.exists()
    assert not database.parent.exists()


def test_initialization_is_an_explicit_opt_in(tmp_path):
    database = tmp_path / "new" / "cybershadow.db"
    resolved = resolve_database_url("sqlite:///" + database.as_posix(), initialize=True)
    assert Path(make_url(resolved).database).parent.exists()


def test_relative_sqlite_path_is_anchored_to_the_project_root(tmp_path, monkeypatch):
    project = tmp_path / "project"
    elsewhere = tmp_path / "elsewhere"
    project.mkdir()
    elsewhere.mkdir()
    (project / "data").mkdir()
    database = project / "data" / "cybershadow.db"
    database.write_bytes(b"")
    monkeypatch.chdir(elsewhere)

    resolved = resolve_database_url("sqlite:///./data/cybershadow.db", root=project)

    assert Path(make_url(resolved).database) == database.resolve()


def test_in_memory_database_needs_no_initialization():
    assert resolve_database_url("sqlite:///:memory:") == "sqlite:///:memory:"


def test_api_import_refuses_missing_database_and_init_command_creates_it(tmp_path):
    database = tmp_path / "fresh.db"
    env = _environment(database)

    refused = subprocess.run(
        [sys.executable, "-c", "import app.db"],
        cwd=BACKEND,
        env=env,
        capture_output=True,
        text=True,
    )
    assert refused.returncode != 0
    assert "Database file not found" in refused.stderr
    assert not database.exists()

    initialized = subprocess.run(
        [sys.executable, "-m", "app.init_db"],
        cwd=BACKEND,
        env=env,
        capture_output=True,
        text=True,
    )
    assert initialized.returncode == 0, initialized.stderr
    assert database.exists()
