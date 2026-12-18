"""Explicit, bounded retry policy for transient monitoring failures."""

from __future__ import annotations

import math
import random
from collections.abc import Callable


class TransientMonitoringError(RuntimeError):
    """A caller-classified transient failure safe to retry before staging."""


def retry_delay_seconds(
    attempt_number: int,
    *,
    base_seconds: float = 1.0,
    max_seconds: float = 60.0,
    jitter_ratio: float = 0.2,
    random_value: Callable[[], float] = random.random,
) -> float:
    """Return capped exponential backoff with injectable symmetric jitter."""
    if (
        isinstance(attempt_number, bool)
        or not isinstance(attempt_number, int)
        or attempt_number < 1
    ):
        raise ValueError("attempt_number must be a positive integer")
    for name, value in (
        ("base_seconds", base_seconds),
        ("max_seconds", max_seconds),
        ("jitter_ratio", jitter_ratio),
    ):
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError(f"{name} must be finite and numeric")
        if not math.isfinite(value):
            raise ValueError(f"{name} must be finite and numeric")
    if base_seconds <= 0 or max_seconds <= 0 or base_seconds > max_seconds:
        raise ValueError("retry delay bounds must satisfy 0 < base <= max")
    if not 0 <= jitter_ratio <= 1:
        raise ValueError("jitter_ratio must be between 0 and 1")
    sample = random_value()
    if isinstance(sample, bool) or not isinstance(sample, (int, float)):
        raise ValueError("random_value must return a number between 0 and 1")
    if not math.isfinite(sample) or not 0 <= sample <= 1:
        raise ValueError("random_value must return a number between 0 and 1")
    cap_attempt = math.ceil(math.log2(max_seconds / base_seconds))
    exponential = (
        max_seconds
        if attempt_number - 1 >= cap_attempt
        else base_seconds * (2 ** (attempt_number - 1))
    )
    factor = 1.0 + ((2.0 * sample) - 1.0) * jitter_ratio
    return min(max_seconds, max(0.0, exponential * factor))
