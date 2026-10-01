"""Near-tied top documents are both shown to the model; a clear winner is shown alone."""
from dataclasses import dataclass

from app.evidence import CLOSE_CALL_MARGIN, select_evidence


@dataclass(frozen=True)
class Item:
    document_id: int
    score: float


def ranked(*pairs):
    return [Item(document_id, score) for document_id, score in pairs]


def test_a_clear_winner_is_shown_alone():
    found = ranked((1, 0.65), (2, 0.52), (3, 0.50))
    assert select_evidence(found, 1, "How many vacation days?") == found[:1]


def test_a_near_tie_shows_both_documents():
    found = ranked((1, 0.4193), (2, 0.4181), (3, 0.4128))  # the real "work email on my own phone" scores
    assert select_evidence(found, 1, "Can I read work email on my own phone?") == found[:2]


def test_the_margin_boundary():
    inside = ranked((1, 0.50), (2, 0.50 - CLOSE_CALL_MARGIN + 0.001))
    outside = ranked((1, 0.50), (2, 0.50 - CLOSE_CALL_MARGIN - 0.001))
    assert len(select_evidence(inside, 1, "q")) == 2
    assert len(select_evidence(outside, 1, "q")) == 1


def test_a_second_chunk_of_the_same_document_is_not_a_second_source():
    found = ranked((1, 0.60), (1, 0.59), (2, 0.40))
    assert select_evidence(found, 1, "q") == found[:1]  # the first other-document chunk is not close


def test_the_second_document_is_the_best_other_document_even_behind_a_same_document_chunk():
    found = ranked((1, 0.60), (1, 0.595), (2, 0.59))
    assert select_evidence(found, 1, "q") == [found[0], found[2]]


def test_nothing_widens_without_a_question():
    found = ranked((1, 0.50), (2, 0.50))
    assert select_evidence(found, 1) == found[:1]


def test_an_explicit_larger_limit_is_respected():
    found = ranked((1, 0.50), (2, 0.50), (3, 0.50))
    assert select_evidence(found, 2, "q") == found[:2]
    assert select_evidence(found, 3, "q") == found[:3]


def test_a_single_result_stays_single():
    found = ranked((1, 0.50))
    assert select_evidence(found, 1, "q") == found


def test_compound_questions_still_widen_when_the_second_source_is_relevant_enough():
    found = ranked((1, 0.62), (2, 0.50))  # a 0.12 gap is no near-tie, but 0.50 >= 0.75 * 0.62
    assert select_evidence(found, 1, "Can I deploy on Thursday, and when is the postmortem due?") == found[:2]
    assert select_evidence(found, 1, "When is the postmortem due?") == found[:1]
