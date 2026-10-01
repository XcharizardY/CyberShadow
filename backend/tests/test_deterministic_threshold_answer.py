"""Tests for deterministic answers around numeric policy thresholds."""

import pytest

from evaluation import run as benchmark
from app.evidence import unsupported_reason
from app.rag import Retrieved, deterministic_procurement_nda_answer, deterministic_threshold_answer


POLICY = (
    "# Procurement policy Purchases under 5,000 SAR need manager approval. "
    "Purchases from 5,000 to 50,000 SAR need director approval and two quotes. "
    "Purchases above 50,000 SAR need CFO approval and a competitive tender."
)


@pytest.mark.parametrize(
    "amount,expected",
    [
        ("4,999", "Purchases under 5,000 SAR need manager approval."),
        ("5,000", "Purchases from 5,000 to 50,000 SAR need director approval and two quotes."),
        ("5,001", "Purchases from 5,000 to 50,000 SAR need director approval and two quotes."),
        ("49,999", "Purchases from 5,000 to 50,000 SAR need director approval and two quotes."),
        ("50,000", "Purchases from 5,000 to 50,000 SAR need director approval and two quotes."),
        ("50,001", "Purchases above 50,000 SAR need CFO approval and a competitive tender."),
    ],
)
def test_threshold_rule_returns_the_matching_source_sentence_at_boundaries(amount, expected):
    question = f"Which approval and quote rules apply to a {amount} SAR purchase?"

    assert deterministic_threshold_answer(question, [POLICY]) == expected


def test_threshold_rule_fails_closed_for_compound_or_ambiguous_questions():
    policy = "Purchases from 5,000 to 50,000 SAR need director approval."
    duplicate_policy = policy + " Purchases between 5,000 and 50,000 SAR need finance approval."

    assert deterministic_threshold_answer(
        "I want to buy a 20,000 SAR service, and the vendor must sign our NDA. Who approves it?", [policy]
    ) is None
    assert deterministic_threshold_answer("What applies to 20,000 SAR and 30,000 SAR purchases?", [policy]) is None
    assert deterministic_threshold_answer("Who approves a purchase below 5,000 SAR?", [policy]) is None
    assert deterministic_threshold_answer("Who approves a 20,000 SAR purchase?", [duplicate_policy]) is None


def test_threshold_rule_requires_authorized_evidence_with_supported_range_language():
    assert deterministic_threshold_answer("Who approves a 20,000 SAR purchase?", []) is None
    assert deterministic_threshold_answer("Who approves a 20,000 SAR purchase?", ["Purchases usually need approval."]) is None
    assert deterministic_threshold_answer("Who approves a 20,000 SAR purchase?", ["Purchases from five to fifty SAR need approval."]) is None


def test_compound_procurement_nda_rule_composes_only_both_matching_policy_sentences():
    procurement = Retrieved(
        1, "finance/procurement-policy.md", 1,
        "Purchases from 5,000 to 50,000 SAR need director approval and two quotes.", .9,
    )
    nda = Retrieved(
        2, "legal/nda-policy.md", 2,
        "An employee must sign an NDA before receiving Confidential information from a partner. "
        "Only the Legal department may sign an NDA on behalf of the company.", .8,
    )
    query = "I want to buy a 20,000 SAR service, and the vendor must sign our NDA. Who approves the purchase, and who signs the NDA?"

    answer = deterministic_procurement_nda_answer(query, [procurement, nda])
    assert answer == (
        "Purchases from 5,000 to 50,000 SAR need director approval and two quotes. "
        "Only the Legal department may sign an NDA on behalf of the company."
    )
    assert unsupported_reason(answer, [procurement.text, nda.text], query) is None
    assert deterministic_procurement_nda_answer(query, [procurement]) is None
    assert deterministic_procurement_nda_answer(query, [procurement, nda, nda]) is None


def test_company_v5_production_benchmark_uses_the_compound_policy_rule(monkeypatch):
    monkeypatch.setattr(
        benchmark, "hybrid_score",
        lambda query, vector_score, text: 1.0 if "Purchases from 5,000" in text or "Only the Legal department" in text else 0.0,
    )
    report = benchmark.run(
        "deterministic", 3, "hybrid", "company_v5", "heldout",
        question_ids={"v4-multi-procure-nda"},
    )
    case = report["cases"][0]

    assert case["answer_source"] == "deterministic_compound_policy"
    assert case["answer_keyword_match"] is True
    assert case["model_visible_documents"] == ["finance/procurement-policy.md", "legal/nda-policy.md"]
