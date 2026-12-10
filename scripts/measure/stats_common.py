"""Shared statistics helpers for scripts/measure — one Wilson implementation.

Before this module the 95% Wilson score interval was copy-pasted into four
measurement scripts, with two different z constants (1.96 and 1.959964).
Numbers agreed to the third decimal, but a fix would have needed four edits.
The canonical z below matches kristina-brain-core's drydock_math.wilson_ci.

Run the scripts standalone (`python scripts/measure/<script>.py`); they import
this sibling module either directly or via the path bootstrap in their wrapper.
"""

from __future__ import annotations

import math

CANONICAL_Z_95 = 1.959964
"""Two-sided 95% normal quantile (z = 1.96 is a rounding of this)."""


def wilson_ci(hits: int, total: int, *, z: float = CANONICAL_Z_95) -> tuple[float, float]:
    """95% Wilson score interval for a proportion, clamped to [0, 1].

    Wilson rather than the textbook normal interval: at small samples the
    normal interval runs past 0 and 1, which reads as certainty about the
    impossible. `total <= 0` returns (0.0, 0.0).
    """
    if total <= 0:
        return (0.0, 0.0)
    h = max(0, min(hits, total))
    p = h / total
    z2 = z * z
    denom = 1.0 + z2 / total
    centre = (p + z2 / (2.0 * total)) / denom
    margin = z * math.sqrt(p * (1.0 - p) / total + z2 / (4.0 * total * total)) / denom
    return (max(0.0, centre - margin), min(1.0, centre + margin))


def wilson_pct(hits: int, total: int, *, z: float = CANONICAL_Z_95) -> tuple[float, float, float]:
    """(rate, low, high) in percent rounded to 1 decimal — the report shape."""
    if total <= 0:
        return (0.0, 0.0, 0.0)
    low, high = wilson_ci(hits, total, z=z)
    return (round(100 * hits / total, 1), round(100 * low, 1), round(100 * high, 1))
