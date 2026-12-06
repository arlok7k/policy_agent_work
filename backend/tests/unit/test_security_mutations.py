"""Mutation results must not hide infrastructure errors or unsafe execution."""

import subprocess
import sys
from collections import Counter
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from scripts import security_mutations as mutations


def test_curated_mutant_catalog_is_complete_and_unambiguous() -> None:
    assert len(mutations.MUTANTS) == 15
    assert len({mutant.name for mutant in mutations.MUTANTS}) == 15
    assert Counter(mutant.group for mutant in mutations.MUTANTS) == {
        "hmac": 5,
        "csrf": 3,
        "safeguards": 4,
        "authorization": 3,
    }
    assert all(
        mutant.path.startswith("backend/app/") and mutant.before and mutant.before != mutant.after
        for mutant in mutations.MUTANTS
    )


@pytest.mark.parametrize(
    ("returncode", "output", "expected"),
    [
        (0, "7 passed in 0.10s\n", "passed"),
        (0, "no tests ran in 0.01s\n", "error"),
        (0, "1 passed, 1 skipped in 0.10s\n", "error"),
        (0, "1 passed, 1 xfailed in 0.10s\n", "error"),
        (1, "FAILED backend/tests/unit/test_x.py::test_x\n1 failed in 0.10s\n", "failed"),
        (1, "FAILED test_x\nERROR at setup of test_y\n", "error"),
        (2, "ERROR during collection\n", "error"),
    ],
)
def test_pytest_outcomes_distinguish_test_failures_from_errors(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, returncode: int, output: str, expected: str
) -> None:
    monkeypatch.setattr(
        mutations.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(returncode=returncode, stdout=output),
    )
    assert mutations._pytest(tmp_path, "csrf") == expected


def test_pytest_timeout_is_not_counted_as_a_kill(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    def timeout(*args: Any, **kwargs: Any) -> None:
        raise subprocess.TimeoutExpired("pytest", 180)

    monkeypatch.setattr(mutations.subprocess, "run", timeout)
    assert mutations._pytest(tmp_path, "csrf") == "error"


def test_runner_requires_an_explicitly_disposable_cluster_before_copying(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sys, "argv", ["security_mutations"])
    monkeypatch.setenv("TEST_DATABASE_DISPOSABLE", "1")
    monkeypatch.setenv("TEST_REDIS_DISPOSABLE", "1")
    monkeypatch.delenv("TEST_PG_CLUSTER_DISPOSABLE", raising=False)
    monkeypatch.setattr(mutations, "_copy", lambda root: pytest.fail("unsafe copy"))
    with pytest.raises(SystemExit) as error:
        mutations.main()
    assert error.value.code == 2


def test_runner_verifies_no_ip_route_before_copying(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "argv", ["security_mutations"])
    for name in ("TEST_DATABASE_DISPOSABLE", "TEST_PG_CLUSTER_DISPOSABLE", "TEST_REDIS_DISPOSABLE"):
        monkeypatch.setenv(name, "1")

    def unsafe_network() -> None:
        raise RuntimeError("Test IP networking is not disabled")

    monkeypatch.setattr(mutations, "_assert_no_ip_routing", unsafe_network, raising=False)
    monkeypatch.setattr(mutations, "_copy", lambda root: pytest.fail("unsafe copy"))
    with pytest.raises(RuntimeError, match="networking is not disabled"):
        mutations.main()


@pytest.mark.parametrize(
    ("allow_survivors", "matches", "expected"),
    [(False, True, 1), (True, True, 0), (True, False, 1)],
)
def test_survivors_are_only_allowed_explicitly_and_invalid_mutations_always_fail(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    allow_survivors: bool,
    matches: bool,
    expected: int,
) -> None:
    args = ["security_mutations"] + (["--allow-survivors"] if allow_survivors else [])
    monkeypatch.setattr(sys, "argv", args)
    for name in ("TEST_DATABASE_DISPOSABLE", "TEST_PG_CLUSTER_DISPOSABLE", "TEST_REDIS_DISPOSABLE"):
        monkeypatch.setenv(name, "1")
    monkeypatch.setattr(mutations, "_assert_no_ip_routing", lambda: None, raising=False)
    mutant = mutations.Mutant("probe", "csrf", "subject.py", "original", "mutated")
    monkeypatch.setattr(mutations, "MUTANTS", (mutant,))
    monkeypatch.setattr(mutations, "_pytest", lambda root, group: "passed")

    class RetainedTemporaryDirectory:
        def __init__(self, **kwargs: Any) -> None:
            pass

        def __enter__(self) -> str:
            return str(tmp_path)

        def __exit__(self, *args: object) -> None:
            pass

    monkeypatch.setattr(mutations.tempfile, "TemporaryDirectory", RetainedTemporaryDirectory)

    def copy(root: Path) -> None:
        (root / "subject.py").write_text("original" if matches else "other", encoding="utf-8")

    monkeypatch.setattr(mutations, "_copy", copy)
    assert mutations.main() == expected
    # The disposable source must be restored even when the test survives.
    assert (tmp_path / "source/subject.py").read_text(encoding="utf-8") == (
        "original" if matches else "other"
    )
