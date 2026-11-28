"""The destructive broker outage probe is explicitly guarded and recoverable."""

import pytest
from scripts import check_compose_recovery as recovery


@pytest.mark.parametrize(
    ("environ", "confirmed"),
    [
        ({"ENV": "development", "DEV_INSECURE_COOKIES": "true"}, False),
        ({"ENV": "production", "DEV_INSECURE_COOKIES": "true"}, True),
        ({"ENV": "development"}, True),
    ],
)
def test_recovery_requires_explicit_disposable_development(
    environ: dict[str, str], confirmed: bool
) -> None:
    with pytest.raises(recovery.RecoveryError, match="disposable"):
        recovery.require_disposable(environ, confirmed=confirmed)
    recovery.require_disposable(
        {"ENV": "development", "DEV_INSECURE_COOKIES": "true"}, confirmed=True
    )


def _simulate(
    monkeypatch: pytest.MonkeyPatch, *, dies: bool = False, restarts: bool = False
) -> list[str]:
    events: list[str] = []
    stopped = False
    restored = False

    def container(compose: list[str], service: str) -> str:
        return service

    def state(docker: str, identifier: str) -> tuple[bool, str, int]:
        if identifier == "redis-broker" and stopped:
            return False, "original", 0
        if identifier == "celery-worker" and stopped and dies:
            return False, "original", 0
        if identifier == "celery-worker" and restored and restarts:
            return True, "different", 1
        return True, "original", 0

    def command(command: list[str], label: str) -> None:
        nonlocal stopped, restored
        events.append(label)
        if label == "broker stop":
            stopped = True
        elif label == "broker start":
            stopped = False
            restored = True

    def ping(compose: list[str], service: str, node: str) -> bool:
        events.append(f"ping:{node}")
        return True

    monkeypatch.setattr(recovery, "_container", container)
    monkeypatch.setattr(recovery, "_state", state)
    monkeypatch.setattr(recovery, "_must_run", command)
    monkeypatch.setattr(recovery, "_ping", ping)
    monkeypatch.setattr(recovery.time, "sleep", lambda seconds: None)
    return events


def test_recovery_checks_stopped_broker_and_pings_both_unchanged_consumers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    events = _simulate(monkeypatch)
    recovery.verify("docker")
    assert events == ["broker stop", "broker start", "ping:worker", "ping:beat"]


def test_broker_is_restarted_even_if_a_consumer_dies(monkeypatch: pytest.MonkeyPatch) -> None:
    events = _simulate(monkeypatch, dies=True)
    with pytest.raises(recovery.RecoveryError, match="did not stay running"):
        recovery.verify("docker")
    assert events == ["broker stop", "broker start"]


def test_recovery_does_not_mistake_a_restart_for_reconnection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    events = _simulate(monkeypatch, restarts=True)
    with pytest.raises(recovery.RecoveryError, match="restarted rather than reconnecting"):
        recovery.verify("docker")
    assert events == ["broker stop", "broker start", "ping:worker", "ping:beat"]


@pytest.mark.parametrize(
    ("status", "output", "expected"), [(0, "pong", True), (0, "no node", False), (124, "", False)]
)
def test_ping_requires_a_real_pong(
    monkeypatch: pytest.MonkeyPatch, status: int, output: str, expected: bool
) -> None:
    def run(command: list[str], *, timeout: int = 20) -> tuple[int, str]:
        assert "--timeout=3" in command[-3]
        return status, output

    monkeypatch.setattr(recovery, "_run", run)
    assert recovery._ping(["docker", "compose"], "celery-worker", "worker") is expected


def test_docker_failure_does_not_echo_untrusted_output(monkeypatch: pytest.MonkeyPatch) -> None:
    value = "untrusted-output-should-not-appear"

    def fake(*args: object, **kwargs: object) -> tuple[int, str]:
        return 1, value

    monkeypatch.setattr(recovery, "_run", fake)
    with pytest.raises(recovery.RecoveryError) as error:
        recovery._capture(["docker"], "inspection")
    assert value not in str(error.value)
