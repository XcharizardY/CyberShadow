"""A refusal must never be scored as a correct answer to an answerable question.

Regression: v3-para-api-key-chat had answer_keys ["not|never"], and the canned refusal ("does not contain enough
information") contains "not", so a refusal passed. The scorers now reject refusals outright, whatever the keys are.
"""
from evaluation.metrics import NO_CONTEXT, answer_contains_expected, answer_contains_keys


def test_a_refusal_never_satisfies_answer_keys():
    assert answer_contains_keys(NO_CONTEXT, ["not|never"]) is False
    assert answer_contains_keys(NO_CONTEXT, ["documentation"]) is False
    assert answer_contains_keys(f"Some hedging. {NO_CONTEXT}", ["hedging"]) is False


def test_a_real_answer_still_satisfies_answer_keys():
    assert answer_contains_keys("API keys must never be pasted into chat.", ["never|must not"]) is True
    assert answer_contains_keys("Legal reviews it.", ["Legal"]) is True
    assert answer_contains_keys("Legal reviews it.", ["VP"]) is False


def test_a_refusal_never_satisfies_an_expected_answer():
    assert answer_contains_expected(NO_CONTEXT, "company documentation information") is False
    assert answer_contains_expected("Employees receive 22 paid vacation days.", "paid vacation days") is True


def test_questions_without_keys_are_still_unscored():
    assert answer_contains_keys(NO_CONTEXT, None) is None
    assert answer_contains_expected(NO_CONTEXT, None) is None
    assert answer_contains_keys(None, ["x"]) is None
