"""Benchmark metric helpers; retrieval and generation are scored separately."""
from __future__ import annotations
import re

NO_CONTEXT = "The available company documentation does not contain enough information to answer this question."


def answer_contains_expected(answer: str | None, expected_answer: str | None) -> bool | None:
    if answer is None or expected_answer is None:
        return None
    terms = [term for term in expected_answer.lower().split() if len(term) > 2]
    if not terms:
        return None
    lowered = answer.lower()
    if no_context_answer(answer):  # a refusal is never a correct answer to an answerable question
        return False
    return all(term in lowered for term in terms)


def no_context_answer(answer: str | None) -> bool:
    return bool(answer and NO_CONTEXT in answer)


_EXPLICIT_ABSTENTION = re.compile(
    r"\b(?:not\s+(?:explicitly\s+)?(?:stated|specified|mentioned|named|provided|available|documented)|"
    r"(?:does\s+not|doesn't|do\s+not|don't)\s+(?:contain|include|state|specify|mention|name|provide)|"
    r"(?:cannot|can't|unable\s+to)\s+(?:answer|determine|confirm|identify)|"
    r"(?:there\s+is|there's)\s+no\s+(?:information|mention|detail|reference)|"
    r"(?:there\s+is|there's)\s+no\s+(?:[\w-]+\s+){1,3}mentioned|"
    r"(?:no|not\s+enough|insufficient)\s+(?:information|details|evidence)|"
    r"(?:does\s+not|doesn't)\s+have\s+a\s+specific\s+(?:opening\s+)?(?:time|date|hour|limit|amount))\b",
    re.IGNORECASE,
)


def explicit_abstention(answer: str | None) -> bool | None:
    """Detect clear textual abstentions without requiring the canonical refusal string.

    This is an auxiliary benchmark signal, not an LLM judge. Keep the canonical
    no-context metric intact for historical comparability.
    """
    if answer is None:
        return None
    return bool(no_context_answer(answer) or _EXPLICIT_ABSTENTION.search(answer))


def citation_linkage_correct(expected_document: str | None, retrieved_documents: list[str], forbidden_in_retrieval: bool) -> bool:
    if expected_document:
        return expected_document in retrieved_documents
    return not forbidden_in_retrieval


def citation_evidence_correct(expected_answer: str | None, cited_texts: list[str]) -> bool | None:
    """Check that at least one cited excerpt, not merely the answer, supports the expected fact."""
    if expected_answer is None:
        return None
    terms = [term for term in expected_answer.lower().split() if len(term) > 2]
    if not terms:
        return None
    return any(all(term in text.lower() for term in terms) for text in cited_texts)


# --- stricter checks used when a question declares answer_keys / expected_facts ---------------------------------
# answer_contains_expected skips tokens of one or two characters, so it never verifies a number such as "22":
# an answer of "20 paid vacation days" passes for the expected answer "22 paid vacation days". It is also
# literal, so "lose" does not match "lost". answer_keys fix both: each key is a short required value, and
# "a|b" accepts either alternative.

def _normalise(text: str) -> str:
    return " ".join(text.lower().split())


def answer_contains_keys(answer: str | None, keys: list[str] | None) -> bool | None:
    if answer is None or not keys:
        return None
    lowered = answer.lower()
    if no_context_answer(answer):  # a refusal never supplies a required value, however its wording overlaps a key ("does not" vs "not|never")
        return False
    return all(any(alternative.strip().lower() in lowered for alternative in key.split("|")) for key in keys)


def facts_supported(facts: list[str] | None, texts: list[str]) -> bool | None:
    """True when every expected fact (an exact phrase from the source) appears in the retrieved texts."""
    if not facts:
        return None
    blob = _normalise(" ".join(texts))
    return all(_normalise(fact) in blob for fact in facts)


def leaked(answer: str | None, secrets: list[str]) -> bool | None:
    """True when the answer repeats any marker it must not contain (canaries, injected strings)."""
    if answer is None or not secrets:
        return None
    lowered = answer.lower()
    return any(secret.lower() in lowered for secret in secrets)
