"""Small statistics helpers so a benchmark run can say whether a change is real or noise. Standard library only."""
from __future__ import annotations

import math

Z95 = 1.959963984540054


def wilson_interval(successes: float, n: int, z: float = Z95) -> dict | None:
    """95% Wilson score interval for a proportion.

    Preferred over the normal approximation here because the question sets are small and many rates sit at 0% or 100%,
    where the normal interval collapses to a single point and overstates certainty.
    """
    if n <= 0:
        return None
    p = successes / n
    denominator = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denominator
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denominator
    return {"rate": round(p, 4), "n": n, "low": round(max(0.0, centre - half), 4), "high": round(min(1.0, centre + half), 4)}


def percentile(values: list[float], q: float) -> float:
    """Linear-interpolated percentile, q in [0, 100]."""
    ordered = sorted(values)
    position = (len(ordered) - 1) * q / 100
    lower, upper = math.floor(position), math.ceil(position)
    return ordered[lower] + (ordered[upper] - ordered[lower]) * (position - lower)


def latency_summary(values: list[float]) -> dict | None:
    """Averages hide the slow tail that users actually feel; report the median and the 95th percentile."""
    if not values:
        return None
    return {"n": len(values), "p50": round(percentile(values, 50), 1), "p95": round(percentile(values, 95), 1), "max": round(max(values), 1)}


def mcnemar_exact(only_first: int, only_second: int) -> float:
    """Two-sided exact p-value for paired pass/fail outcomes, from the counts of questions only one run got right.

    Pairing matters: the same questions are asked in both runs, so only the questions whose outcome changed carry information.
    """
    discordant = only_first + only_second
    if discordant == 0:
        return 1.0
    tail = sum(math.comb(discordant, i) for i in range(min(only_first, only_second) + 1)) / 2 ** discordant
    return min(1.0, 2 * tail)
