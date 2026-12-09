"""Offline tests for typed DNS and dual-stack result contracts."""

import pytest

from engine.dns_resolution import AResult, AAAAResult, DNSOutcome, DNSResolution


def test_ipv4_only_result_preserves_independent_aaaa_nodata():
    result = DNSResolution(
        hostname="v4.example.test",
        observed_at="2026-12-09T15:00:00Z",
        resolver_id="test-resolver-a",
        a=AResult(DNSOutcome.RESOLVED, ("192.0.2.10",)),
        aaaa=AAAAResult(DNSOutcome.NODATA),
    )

    assert result.addresses == ("192.0.2.10",)
    assert result.has_any_address
    assert result.is_complete


def test_ipv6_only_result_is_valid_without_ipv4():
    result = DNSResolution(
        hostname="v6.example.test",
        observed_at="2026-12-09T15:00:00Z",
        resolver_id="test-resolver-a",
        a=AResult(DNSOutcome.NODATA),
        aaaa=AAAAResult(DNSOutcome.RESOLVED, ("2001:db8::10",)),
    )

    assert result.addresses == ("2001:db8::10",)
    assert result.is_complete


def test_dual_stack_answers_are_normalized_and_deduplicated():
    result = DNSResolution(
        hostname="dual.example.test",
        observed_at="2026-12-09T15:00:00Z",
        resolver_id="test-resolver-a",
        a=AResult(DNSOutcome.RESOLVED, ("192.0.2.10", "192.0.2.10")),
        aaaa=AAAAResult(DNSOutcome.RESOLVED, ("2001:0db8:0:0::10",)),
    )

    assert result.addresses == ("192.0.2.10", "2001:db8::10")


def test_ipv4_success_is_not_erased_by_ipv6_timeout():
    result = DNSResolution(
        hostname="partial.example.test",
        observed_at="2026-12-09T15:00:00Z",
        resolver_id="test-resolver-a",
        a=AResult(DNSOutcome.RESOLVED, ("192.0.2.10",)),
        aaaa=AAAAResult(DNSOutcome.TIMEOUT),
    )

    assert result.addresses == ("192.0.2.10",)
    assert result.has_any_address
    assert not result.is_complete


def test_timeout_cannot_be_misrepresented_as_nxdomain_or_an_empty_success():
    with pytest.raises(ValueError, match="RESOLVED requires"):
        AResult(DNSOutcome.RESOLVED)

    result = DNSResolution(
        hostname="timeout.example.test",
        observed_at="2026-12-09T15:00:00Z",
        resolver_id="test-resolver-a",
        a=AResult(DNSOutcome.TIMEOUT),
        aaaa=AAAAResult(DNSOutcome.TIMEOUT),
    )
    assert not result.has_any_address
    assert not result.is_complete


def test_address_family_mismatch_is_rejected():
    with pytest.raises(ValueError, match="address family"):
        AResult(DNSOutcome.RESOLVED, ("2001:db8::10",))


def test_nxdomain_cannot_carry_stale_or_current_addresses():
    with pytest.raises(ValueError, match="non-resolved"):
        AAAAResult(DNSOutcome.NXDOMAIN, ("2001:db8::10",))


def test_invalid_retry_count_is_rejected():
    with pytest.raises(ValueError, match="retry_count"):
        DNSResolution(
            hostname="x.example.test",
            observed_at="2026-12-09T15:00:00Z",
            resolver_id="test-resolver-a",
            a=AResult(DNSOutcome.NODATA),
            aaaa=AAAAResult(DNSOutcome.NODATA),
            retry_count=-1,
        )


@pytest.mark.parametrize(
    "outcome",
    [
        DNSOutcome.SERVFAIL,
        DNSOutcome.REFUSED,
        DNSOutcome.CANCELLED,
        DNSOutcome.DEADLINE_EXCEEDED,
        DNSOutcome.RESOLVER_ERROR,
    ],
)
def test_transient_or_incomplete_outcomes_never_mark_resolution_complete(outcome):
    result = DNSResolution(
        hostname="incomplete.example.test",
        observed_at="2026-12-09T15:00:00Z",
        resolver_id="test-resolver-a",
        a=AResult(outcome),
        aaaa=AAAAResult(DNSOutcome.NODATA),
    )
    assert not result.has_any_address
    assert not result.is_complete


def test_multiple_ipv6_answers_are_normalized_and_deduplicated():
    result = DNSResolution(
        hostname="multi-v6.example.test",
        observed_at="2026-12-09T15:00:00Z",
        resolver_id="test-resolver-a",
        a=AResult(DNSOutcome.NODATA),
        aaaa=AAAAResult(
            DNSOutcome.RESOLVED,
            ("2001:0db8::1", "2001:db8:0:0::1", "2001:db8::2"),
        ),
    )
    assert result.addresses == ("2001:db8::1", "2001:db8::2")


def test_naive_observation_timestamp_is_rejected():
    with pytest.raises(ValueError, match="timezone offset"):
        DNSResolution(
            hostname="x.example.test",
            observed_at="2026-12-09T15:00:00",
            resolver_id="test-resolver-a",
            a=AResult(DNSOutcome.NODATA),
            aaaa=AAAAResult(DNSOutcome.NODATA),
        )


def test_stale_answers_are_separate_from_current_addresses():
    stale = AResult(
        DNSOutcome.TIMEOUT,
        stale_addresses=("192.0.2.20",),
        stale_observed_at="2026-12-09T12:00:00Z",
        stale_ttl_seconds=120,
    )
    result = DNSResolution(
        hostname="app.example.test",
        observed_at="2026-12-09T12:01:00Z",
        resolver_id="test-resolver",
        a=stale,
        aaaa=AAAAResult(DNSOutcome.NODATA),
    )

    assert result.addresses == ()
    assert result.stale_addresses == ("192.0.2.20",)
    assert result.has_any_stale_address
    assert not result.has_any_address
    assert not result.is_complete


def test_stale_answers_reject_wrong_family_and_missing_timestamp():
    with pytest.raises(ValueError, match="stale address family"):
        AResult(
            DNSOutcome.TIMEOUT,
            stale_addresses=("2001:db8::20",),
            stale_observed_at="2026-12-09T12:00:00Z",
        )
    with pytest.raises(ValueError, match="original timestamp"):
        AResult(DNSOutcome.TIMEOUT, stale_addresses=("192.0.2.20",))


def test_nxdomain_cannot_contradict_a_resolved_other_family():
    result = DNSResolution(
        hostname="mixed.example.test",
        observed_at="2026-12-09T12:05:00Z",
        resolver_id="test-resolver",
        a=AResult(DNSOutcome.NXDOMAIN),
        aaaa=AAAAResult(DNSOutcome.RESOLVED, ("2001:db8::25",)),
    )

    assert result.is_consistent is False
    assert result.is_complete is False
