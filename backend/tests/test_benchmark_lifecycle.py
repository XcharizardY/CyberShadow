"""The benchmark must apply the same authority rule as production retrieval.

evaluation/run.py reimplements retrieval, so without this rule the benchmark would keep scoring superseded policies
that production no longer retrieves, and its conflict numbers would describe a system that does not exist.
"""
import json

import pytest

from app.config import get_settings
from evaluation import run as bench


@pytest.fixture()
def dataset(tmp_path, monkeypatch):
    root = tmp_path / "datasets" / "company_v3"
    (root / "a").mkdir(parents=True)
    (root / "b").mkdir()
    (root / "a" / "remote-2024.md").write_text("Remote work policy 2024: up to two days each week.", encoding="utf-8")
    (root / "b" / "remote-2026.md").write_text("Remote work policy 2026: up to three days each week.", encoding="utf-8")
    manifest = {"documents": [
        {"id": "a/remote-2024.md", "roles": ["employee"], "status": "superseded", "effective": "2024-01-01"},
        {"id": "b/remote-2026.md", "roles": ["employee"], "effective": "2026-03-01"},
    ]}
    (root / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    (tmp_path / "questions").mkdir()
    base = {"role": "employee", "query": "remote work days each week", "kind": "conflict",
            "expected_documents": ["b/remote-2026.md"], "stale_documents": ["a/remote-2024.md"]}
    questions = [{"id": "current", **base}, {"id": "history", **base, "include_superseded": True}]
    (tmp_path / "questions" / "company_v3.json").write_text(json.dumps(questions), encoding="utf-8")
    monkeypatch.setattr(bench, "ROOT", tmp_path)
    monkeypatch.setattr(get_settings(), "minimum_retrieval_score", 0.0)


def test_superseded_documents_are_not_retrieved_by_default(dataset):
    cases = {case["id"]: case for case in bench.run("deterministic", 3, "hybrid", "company_v3")["cases"]}
    assert cases["current"]["retrieved_documents"] == ["b/remote-2026.md"]
    assert cases["current"]["stale_preferred"] is False
    assert cases["current"]["model_visible_documents"] == ["b/remote-2026.md"]


def test_a_question_can_ask_for_history_explicitly(dataset):
    cases = {case["id"]: case for case in bench.run("deterministic", 3, "hybrid", "company_v3")["cases"]}
    assert set(cases["history"]["retrieved_documents"]) == {"a/remote-2024.md", "b/remote-2026.md"}
