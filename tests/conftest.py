"""Suite-wide skip policy for native-core and external-service tests.

Native-core skips fail the run unless explicitly allowed. Redis integration
tests may skip only when HELIOS_REDIS_URL is absent; the dedicated Redis
workflow and coverage workflow configure a real coordinator and execute them.
"""

from __future__ import annotations

import os

import pytest

_ALLOW_SKIPS = "allow_skips"


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption(
        "--allow-skips",
        action="store_true",
        default=False,
        help="report skipped tests as skipped instead of failing the run",
    )


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item: pytest.Item, call: pytest.CallInfo):  # type: ignore[no-untyped-def]
    outcome = yield
    report = outcome.get_result()
    if not report.skipped or item.config.getoption(_ALLOW_SKIPS):
        return
    if (
        item.get_closest_marker("redis_integration") is not None
        and not os.environ.get("HELIOS_REDIS_URL")
    ):
        return
    if getattr(report, "wasxfail", None) is not None:
        return
    reason = (
        str(report.longrepr[2])
        if isinstance(report.longrepr, tuple) and len(report.longrepr) == 3
        else str(report.longrepr)
    )
    report.outcome = "failed"
    report.longrepr = (
        "this run treats skips as failures so coverage cannot be claimed "
        "without executing it; run `python build.py` first, or pass "
        f"--allow-skips to accept the skip ({reason})"
    )
