"""SA2-9: ranking metrics for the risk queue (evaluation/security_metrics.py)."""
import math
import random

import pytest

from evaluation import security_metrics as m


def test_precision_counts_relevant_items_in_the_first_k_ranks():
    ranked = ["a", "b", "c", "d", "e"]
    assert m.precision_at_k(ranked, {"a", "c", "x"}, 5) == 2 / 5
    assert m.precision_at_k(ranked, {"a", "c", "x"}, 3) == 2 / 3
    assert m.precision_at_k(ranked, {"a"}, 1) == 1.0
    assert m.precision_at_k(ranked, {"e"}, 4) == 0.0


def test_precision_penalises_a_list_shorter_than_k_and_counts_repeats_once():
    assert m.precision_at_k(["a"], {"a"}, 3) == 1 / 3
    assert m.precision_at_k(["a", "a", "a"], {"a"}, 3) == 1 / 3
    assert m.precision_at_k([], {"a"}, 5) == 0.0


def test_precision_is_undefined_when_nothing_is_relevant():
    assert m.precision_at_k(["a", "b"], set(), 5) is None
    assert m.precision_at_k(["a", "b"], [], 5) is None


@pytest.mark.parametrize("k", [0, -1, 1.5, True, None])
def test_k_must_be_a_positive_whole_number(k):
    with pytest.raises(ValueError):
        m.precision_at_k(["a"], {"a"}, k)
    with pytest.raises(ValueError):
        m.ndcg_at_k(["a"], {"a": 1.0}, k)


def test_a_perfect_ranking_scores_one_and_a_reversed_one_scores_less():
    gains = {"a": 3.0, "b": 2.0, "c": 1.0}
    assert m.ndcg_at_k(["a", "b", "c"], gains, 3) == 1.0
    reversed_score = m.ndcg_at_k(["c", "b", "a"], gains, 3)
    expected = (1 / math.log2(2) + 2 / math.log2(3) + 3 / math.log2(4)) / (3 / math.log2(2) + 2 / math.log2(3) + 1 / math.log2(4))
    assert reversed_score == pytest.approx(expected) and 0.78 < reversed_score < 0.80


def test_ndcg_only_looks_at_the_first_k_ranks():
    gains = {"a": 3.0, "b": 2.0, "c": 1.0}
    assert m.ndcg_at_k(["a", "c", "b"], gains, 1) == 1.0  # the top item is the best one; the rest is outside k
    assert m.ndcg_at_k(["c", "b", "a"], gains, 1) == pytest.approx(1 / 3)


def test_the_ideal_ordering_covers_every_labelled_item_not_just_the_returned_ones():
    gains = {"a": 3.0, "b": 2.0}
    returned_only_the_best = m.ndcg_at_k(["a"], gains, 2)
    assert returned_only_the_best == pytest.approx(3 / (3 + 2 / math.log2(3))) and returned_only_the_best < 1.0


def test_an_unlabelled_item_counts_as_zero_gain_and_pushes_labelled_ones_down():
    gains = {"a": 3.0, "b": 2.0}
    assert m.ndcg_at_k(["ghost", "a", "b"], gains, 3) < m.ndcg_at_k(["a", "b", "ghost"], gains, 3) == 1.0


def test_repeated_ids_are_dropped_and_later_items_move_up():
    gains = {"a": 3.0, "b": 2.0}
    assert m.ndcg_at_k(["a", "a", "b"], gains, 2) == m.ndcg_at_k(["a", "b"], gains, 2) == 1.0


def test_ndcg_is_undefined_without_a_positive_gain():
    assert m.ndcg_at_k(["a"], {}, 5) is None
    assert m.ndcg_at_k(["a"], {"a": 0.0, "b": 0.0}, 5) is None


@pytest.mark.parametrize("bad", [-1.0, float("nan"), float("inf"), True])
def test_gains_must_be_finite_and_non_negative(bad):
    with pytest.raises(ValueError):
        m.ndcg_at_k(["a"], {"a": bad}, 3)


def test_ndcg_stays_between_zero_and_one_and_never_improves_by_demoting_a_better_item():
    rng = random.Random(7)
    items = [f"f{i}" for i in range(12)]
    gains = {item: float(rng.randint(0, 100)) for item in items}
    gains["f0"] = 50.0  # guarantee a positive ideal
    for _ in range(200):
        ranked = rng.sample(items, len(items))
        score = m.ndcg_at_k(ranked, gains, 10)
        assert score is not None and 0.0 <= score <= 1.0
        for position in range(len(ranked) - 1):
            upper, lower = ranked[position], ranked[position + 1]
            if gains[upper] < gains[lower]:  # a worse item sits above a better one: swapping can only help
                swapped = ranked[:position] + [lower, upper] + ranked[position + 2:]
                assert m.ndcg_at_k(swapped, gains, 10) >= score - 1e-12


def test_ranking_from_scores_orders_highest_first_with_ties_broken_by_id():
    assert m.ranking_from_scores({"b": 1.0, "a": 1.0, "c": 2.0}) == ["c", "a", "b"]
    assert m.ranking_from_scores({}) == []
    with pytest.raises(ValueError):
        m.ranking_from_scores({"a": float("nan")})


def test_a_reference_ranking_scores_one_against_its_own_scores():
    scores = {"f1": 99.2, "f2": 73.0, "f3": 67.0, "f4": 55.0, "f5": 41.2}
    assert m.ndcg_at_k(m.ranking_from_scores(scores), scores, 10) == 1.0
    assert m.precision_at_k(m.ranking_from_scores(scores), {"f1", "f2"}, 2) == 1.0


def test_mean_defined_skips_undefined_values():
    assert m.mean_defined([1.0, None, 0.5]) == 0.75
    assert m.mean_defined([None, None]) is None
    assert m.mean_defined([]) is None
