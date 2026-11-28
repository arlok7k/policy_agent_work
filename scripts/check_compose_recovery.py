"""Exercise broker outage recovery ONLY on an explicitly disposable Compose stack.

Stopping the broker discards its in-memory queue. The check starts it again even
on failure, but cannot recover lost messages. Do not use this on retained data.
Raw Docker output is deliberately not printed because it may contain secrets.
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import time
from collections.abc import Mapping
from pathlib import Path


class RecoveryError(RuntimeError):
    """Safe, nonsecret failure diagnostic."""


def require_disposable(environ: Mapping[str, str], *, confirmed: bool) -> None:
    if (
        not confirmed
        or environ.get("ENV") != "development"
        or environ.get("DEV_INSECURE_COOKIES", "").lower() != "true"
    ):
        raise RecoveryError(
            "Recovery check requires --disposable, ENV=development and DEV_INSECURE_COOKIES=true"
        )


def _run(command: list[str], *, timeout: int = 20) -> tuple[int, str]:
    try:
        result = subprocess.run(  # noqa: S603 - resolved Docker and fixed argument lists
            command, capture_output=True, text=True, timeout=timeout, check=False
        )
    except subprocess.TimeoutExpired:
        return 124, ""
    except OSError:
        raise RecoveryError("Unable to run Docker") from None
    return result.returncode, result.stdout


def _capture(command: list[str], label: str) -> str:
    status, output = _run(command)
    if status:
        raise RecoveryError(f"Docker {label} failed")
    return output.strip()


def _container(compose: list[str], service: str) -> str:
    identifier = _capture([*compose, "ps", "--all", "--quiet", service], "container lookup")
    if not re.fullmatch(r"[0-9a-f]{12,64}", identifier):
        raise RecoveryError(f"Expected one {service} container")
    return identifier


def _state(docker: str, identifier: str) -> tuple[bool, str, int]:
    template = "{{.State.Running}}|{{.State.StartedAt}}|{{.RestartCount}}"
    raw = _capture([docker, "inspect", "--format", template, identifier], "state inspection")
    parts = raw.split("|")
    if len(parts) != 3 or parts[0] not in {"true", "false"} or not parts[2].isdigit():
        raise RecoveryError("Invalid Docker container state")
    return parts[0] == "true", parts[1], int(parts[2])


def _must_run(command: list[str], label: str) -> None:
    status, _ = _run(command)
    if status:
        raise RecoveryError(f"Docker {label} failed")


def _ping(compose: list[str], service: str, node: str) -> bool:
    script = (
        "exec celery -A app.jobs.compose_worker:celery inspect ping "
        '--destination "$1@$HOSTNAME" --timeout=3'
    )
    status, output = _run(
        [*compose, "exec", "-T", service, "sh", "-ec", script, "_", node], timeout=12
    )
    return status == 0 and "pong" in output.lower()


def verify(docker: str) -> None:
    compose = [docker, "compose", "-f", "infra/docker-compose.yml"]
    names = ("redis-broker", "celery-worker", "celery-beat")
    containers = {name: _container(compose, name) for name in names}
    before = {name: _state(docker, identifier) for name, identifier in containers.items()}
    if any(not state[0] for state in before.values()):
        raise RecoveryError("All broker and Celery containers must initially be running")

    # Once stop is attempted, always try to restart the broker: even a failed
    # Docker stop command may have stopped it before the error was reported.
    try:
        _must_run([*compose, "stop", "-t", "5", "redis-broker"], "broker stop")
        time.sleep(5)  # allow the connected consumers to observe the outage
        if _state(docker, containers["redis-broker"])[0]:
            raise RecoveryError("The broker did not stop for the negative control")
        for name in ("celery-worker", "celery-beat"):
            if _state(docker, containers[name]) != before[name]:
                raise RecoveryError(f"{name} did not stay running during the outage")
    finally:
        _must_run([*compose, "start", "redis-broker"], "broker start")

    deadline = time.monotonic() + 120
    while True:
        worker_ready = _ping(compose, "celery-worker", "worker")
        beat_ready = _ping(compose, "celery-beat", "beat")
        if worker_ready and beat_ready:
            break
        if time.monotonic() >= deadline:
            raise RecoveryError("Celery worker and Beat did not reconnect in time")
        time.sleep(2)
    for name in ("celery-worker", "celery-beat"):
        if _state(docker, containers[name]) != before[name]:
            raise RecoveryError(f"{name} restarted rather than reconnecting in place")
    print("Verified: broker outage and in-place worker/Beat reconnection", flush=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--disposable", action="store_true", help="confirm all stack data is disposable"
    )
    args = parser.parse_args()
    try:
        require_disposable(os.environ, confirmed=args.disposable)
        if not Path("infra/docker-compose.yml").is_file():
            raise RecoveryError("Run from the repository root")
        docker = shutil.which("docker")
        if docker is None:
            raise RecoveryError("Docker is required for the recovery check")
        verify(docker)
    except RecoveryError as error:
        parser.exit(1, f"{error}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
