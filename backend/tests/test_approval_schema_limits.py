"""Boundary tests for approval request validation and payload size limits."""

import pytest
from pydantic import ValidationError

from app.main import ApprovalIn, CreateFileArguments, EditFileArguments


def test_approval_arguments_have_a_bounded_create_file_shape():
    with pytest.raises(ValidationError):
        ApprovalIn.model_validate({"token": "t" * 20, "tool": "create_file", "arguments": {
            "filename": "notes.md", "content": "hello", "extra": {"nested": ["unbounded"]},
        }})

    with pytest.raises(ValidationError):
        ApprovalIn.model_validate({"token": "t" * 20, "tool": "create_file", "arguments": {
            "filename": "notes.md", "content": "x" * 100_001,
        }})

    with pytest.raises(ValidationError):
        ApprovalIn.model_validate({"token": "t" * 20, "tool": "search_documents", "arguments": {}})


def test_approval_arguments_have_a_bounded_edit_file_shape():
    good_edits = [{"old_text": "x", "new_text": "y"}]
    hashes = {"base_sha256": "a" * 64, "result_sha256": "b" * 64}
    # Valid edit_file
    ApprovalIn.model_validate({"token": "t" * 20, "tool": "edit_file", "arguments": {
        "grant_id": 1, "path": "src/main.py", "edits": good_edits,
    }, **hashes})

    # Missing hashes rejected
    with pytest.raises(ValidationError):
        ApprovalIn.model_validate({"token": "t" * 20, "tool": "edit_file", "arguments": {
            "grant_id": 1, "path": "src/main.py", "edits": good_edits,
        }})

    # Extra fields rejected
    with pytest.raises(ValidationError):
        ApprovalIn.model_validate({"token": "t" * 20, "tool": "edit_file", "arguments": {
            "grant_id": 1, "path": "src/main.py", "edits": good_edits, "extra": 1,
        }, **hashes})

    # Too many edits
    with pytest.raises(ValidationError):
        ApprovalIn.model_validate({"token": "t" * 20, "tool": "edit_file", "arguments": {
            "grant_id": 1, "path": "src/main.py", "edits": [{"old_text": "x", "new_text": "y"} for _ in range(21)],
        }, **hashes})

    # Empty edits
    with pytest.raises(ValidationError):
        ApprovalIn.model_validate({"token": "t" * 20, "tool": "edit_file", "arguments": {
            "grant_id": 1, "path": "src/main.py", "edits": [],
        }, **hashes})

    # Missing required fields
    with pytest.raises(ValidationError):
        ApprovalIn.model_validate({"token": "t" * 20, "tool": "edit_file", "arguments": {
            "grant_id": 1, "edits": good_edits,
        }, **hashes})
    with pytest.raises(ValidationError):
        ApprovalIn.model_validate({"token": "t" * 20, "tool": "edit_file", "arguments": {
            "path": "src/main.py", "edits": good_edits,
        }, **hashes})

    # create_file arguments rejected for edit_file
    with pytest.raises(ValidationError):
        ApprovalIn.model_validate({"token": "t" * 20, "tool": "edit_file", "arguments": {
            "filename": "notes.md", "content": "hello",
        }, **hashes})

    # create_file does not accept edit hashes
    with pytest.raises(ValidationError):
        ApprovalIn.model_validate({"token": "t" * 20, "tool": "create_file", "arguments": {
            "filename": "notes.md", "content": "hello",
        }, **hashes})
