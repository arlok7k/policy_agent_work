"""CI refuses non-disposable services and any usable IP route."""

import argparse
import asyncio
import errno
import socket
import sys
from typing import Any

import pytest
from scripts import ci_isolated_checks


class Probe:
    def __init__(self, error: int | None, calls: list[object]) -> None:
        self.error = error
        self.calls = calls

    def __enter__(self) -> Probe:
        return self

    def __exit__(self, *args: object) -> None:
        pass

    def connect(self, address: object) -> None:
        self.calls.append(address)
        if self.error is not None:
            raise OSError(self.error, "probe failure")


def test_network_preflight_requires_both_ipv4_and_ipv6_to_be_unreachable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[object] = []

    def unreachable(*args: Any, **kwargs: Any) -> Probe:
        return Probe(errno.ENETUNREACH, calls)

    monkeypatch.setattr(socket, "socket", unreachable)
    ci_isolated_checks._assert_no_ip_routing()
    assert calls == [("127.0.0.1", 9), ("198.51.100.1", 9), ("::1", 9), ("2001:db8::1", 9)]


@pytest.mark.parametrize("error", [None, errno.EACCES])
def test_network_preflight_fails_closed_on_routable_or_unexpected_state(
    monkeypatch: pytest.MonkeyPatch, error: int | None
) -> None:
    monkeypatch.setattr(socket, "socket", lambda *args, **kwargs: Probe(error, []))
    with pytest.raises(RuntimeError, match="network"):
        ci_isolated_checks._assert_no_ip_routing()


def test_isolated_ci_runs_mutations_after_the_normal_checks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[str, list[str]]] = []
    monkeypatch.setattr(ci_isolated_checks, "_assert_no_ip_routing", lambda: None)
    monkeypatch.setattr(ci_isolated_checks.shutil, "which", lambda name: "/usr/bin/make")
    monkeypatch.setattr(
        ci_isolated_checks.os, "execv", lambda path, args: calls.append((path, args))
    )
    ci_isolated_checks._inside()
    assert calls == [
        (
            "/usr/bin/make",
            ["/usr/bin/make", "check", "security-mutations", f"PYTHON={sys.executable}"],
        )
    ]


def test_ci_requires_explicit_disposable_confirmation(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("CI_DISPOSABLE_SERVICES", raising=False)
    with pytest.raises(RuntimeError, match="disposable"):
        asyncio.run(ci_isolated_checks._run(argparse.Namespace()))


def test_ci_refuses_non_test_database_and_duplicate_services(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CI_DISPOSABLE_SERVICES", "1")
    args = argparse.Namespace(database="production", postgres_port=1, broker_port=2, cache_port=3)
    with pytest.raises(ValueError, match="_test"):
        asyncio.run(ci_isolated_checks._run(args))
    args.database = "disposable_test"
    args.cache_port = args.broker_port
    with pytest.raises(ValueError, match="distinct"):
        asyncio.run(ci_isolated_checks._run(args))


def test_bridge_tasks_are_kept_alive_and_cancelled_before_shutdown(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def exercise() -> None:
        entered = asyncio.Event()
        finished = asyncio.Event()

        async def relay(reader: object, writer: object, *, port: int) -> None:
            try:
                entered.set()
                await asyncio.Event().wait()
            finally:
                finished.set()

        monkeypatch.setattr(ci_isolated_checks, "_relay", relay)
        tracker = ci_isolated_checks._RelayTracker()
        tracker.accept(None, None, port=1)  # type: ignore[arg-type]
        await entered.wait()
        assert len(tracker.tasks) == 1
        await tracker.close()
        assert finished.is_set() and not tracker.tasks

    asyncio.run(exercise())


def test_unexpected_bridge_failure_is_reported_without_exception_contents(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def exercise() -> None:
        async def relay(reader: object, writer: object, *, port: int) -> None:
            raise ValueError("untrusted diagnostic text")

        monkeypatch.setattr(ci_isolated_checks, "_relay", relay)
        tracker = ci_isolated_checks._RelayTracker()
        tracker.accept(None, None, port=1)  # type: ignore[arg-type]
        await asyncio.sleep(0)
        with pytest.raises(RuntimeError, match="Test service bridge failed") as error:
            await tracker.close()
        assert "untrusted diagnostic text" not in str(error.value)

    asyncio.run(exercise())
