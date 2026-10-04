"""Boundary tests for approval request validation and payload size limits."""

import pytest
from pydantic import ValidationError

from app.main import ApprovalIn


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
