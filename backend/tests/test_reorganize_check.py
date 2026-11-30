"""Repository path checks ignore tracked files that have been removed from the working tree."""

from types import SimpleNamespace

from scripts import reorganize


def test_iter_text_files_skips_deleted_git_entries(tmp_path, monkeypatch):
    (tmp_path / ".git").mkdir()
    (tmp_path / "kept.md").write_text("still here", encoding="utf-8")
    monkeypatch.setattr(
        reorganize,
        "git",
        lambda *_args, **_kwargs: SimpleNamespace(stdout="deleted.md\0kept.md\0"),
    )

    assert list(reorganize.iter_text_files(tmp_path)) == ["kept.md"]
