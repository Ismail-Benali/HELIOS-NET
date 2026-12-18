"""Tests for deterministic bounded retry backoff."""

import pytest

from engine.monitoring_retry import retry_delay_seconds


def test_retry_delay_uses_capped_exponential_backoff_and_injected_jitter():
    assert retry_delay_seconds(1, random_value=lambda: 0.5) == 1.0
    assert retry_delay_seconds(2, random_value=lambda: 0.5) == 2.0
    assert retry_delay_seconds(3, random_value=lambda: 0.0) == 3.2
    assert retry_delay_seconds(10, max_seconds=8, random_value=lambda: 1.0) == 8


@pytest.mark.parametrize(
    ("attempt", "kwargs"),
    [
        (0, {}),
        (True, {}),
        (1, {"base_seconds": 0}),
        (1, {"base_seconds": 2, "max_seconds": 1}),
        (1, {"jitter_ratio": 1.1}),
        (1, {"random_value": lambda: 1.1}),
    ],
)
def test_retry_delay_rejects_invalid_policy_inputs(attempt, kwargs):
    with pytest.raises(ValueError):
        retry_delay_seconds(attempt, **kwargs)
