"""Ranking metrics for the security risk queue (plan SA2-9, ADR-025, ADR-027).

The risk queue is a ranked list of finding ids. These helpers score it against a reference ordering:

  * `precision_at_k`: how many of the top k returned items are in the relevant set (divided by k, so a short list is
    penalised: a queue that returns two items cannot score 1.0 at k=5).
  * `ndcg_at_k`: normalised discounted cumulative gain with LINEAR gains (`gain / log2(rank + 1)`), compared with the best
    possible ordering of every labelled item, not only the ones the queue returned. Linear gains suit numeric analyst
    scores; the usual `2**rel - 1` form explodes on 0-100 values.

Conventions shared by both: a repeated id counts once (later items move up), an id with no label counts as gain 0, and
a metric that is undefined for the input (nothing relevant to find) returns None instead of 0 so it cannot drag an
average down. Aggregate with `mean_defined`.

Where the reference comes from matters. Ranking the synthetic corpus by the same `risk-v1` formula the service uses
and scoring the queue against it only proves that the queue implements the formula; it says nothing about whether the
formula ranks what analysts care about. The pilot gate needs rankings supplied by analysts (ADR-027).
"""
from __future__ import annotations

import math
from collections.abc import Collection, Hashable, Iterable, Mapping, Sequence


def _check_k(k: int) -> None:
    if isinstance(k, bool) or not isinstance(k, int) or k < 1:
        raise ValueError("k must be a whole number of at least 1")


def _unique(ranked: Sequence[Hashable]) -> list[Hashable]:
    seen: set[Hashable] = set()
    ordered: list[Hashable] = []
    for item in ranked:
        if item not in seen:
            seen.add(item)
            ordered.append(item)
    return ordered


def _check_gains(gains: Mapping[Hashable, float]) -> None:
    for item, value in gains.items():
        if isinstance(value, bool) or not math.isfinite(value) or value < 0:
            raise ValueError(f"gain for {item!r} must be a finite number of at least 0")


def _dcg(values: Iterable[float]) -> float:
    return sum(value / math.log2(position + 2) for position, value in enumerate(values))


def precision_at_k(ranked: Sequence[Hashable], relevant: Collection[Hashable], k: int) -> float | None:
    """Share of the first k ranks occupied by a relevant item; None when nothing is relevant."""
    _check_k(k)
    wanted = set(relevant)
    if not wanted:
        return None
    return sum(1 for item in _unique(ranked)[:k] if item in wanted) / k


def ndcg_at_k(ranked: Sequence[Hashable], gains: Mapping[Hashable, float], k: int) -> float | None:
    """NDCG@k against `gains` (item -> non-negative gain); None when every gain is zero or there are none."""
    _check_k(k)
    _check_gains(gains)
    ideal = _dcg(sorted(gains.values(), reverse=True)[:k])
    if ideal == 0:
        return None
    actual = _dcg(gains.get(item, 0.0) for item in _unique(ranked)[:k])
    return min(1.0, actual / ideal)  # float rounding must not push a perfect ranking above 1


def ranking_from_scores(scores: Mapping[str, float]) -> list[str]:
    """Ids ordered by score, highest first, ties broken by id so the reference ordering is reproducible."""
    for item, value in scores.items():
        if isinstance(value, bool) or not math.isfinite(value):
            raise ValueError(f"score for {item!r} must be a finite number")
    return sorted(scores, key=lambda item: (-scores[item], item))


def mean_defined(values: Iterable[float | None]) -> float | None:
    """Mean of the values that are defined; None when none are."""
    defined = [value for value in values if value is not None]
    return sum(defined) / len(defined) if defined else None


__all__ = ["mean_defined", "ndcg_at_k", "precision_at_k", "ranking_from_scores"]
