"""Failing crypto regressions must not expose their throwaway credentials."""

import os
import secrets
import subprocess
import sys
from pathlib import Path

import pytest

from tests.sensitive import Redacted, assert_not_disclosed


@pytest.mark.parametrize(
    ("mode", "selection"),
    [
        (
            "csrf-result",
            "backend/tests/unit/test_csrf.py::"
            "test_csrf_uses_constant_time_comparisons_for_both_checks",
        ),
        (
            "csrf-calls",
            "backend/tests/unit/test_csrf.py::"
            "test_csrf_uses_constant_time_comparisons_for_both_checks",
        ),
        (
            "hmac-spy",
            "backend/tests/unit/test_pb4_fix_webhook.py::"
            "test_signature_uses_constant_time_digest_comparison",
        ),
        (
            "hmac-valid",
            "backend/tests/unit/test_pb4_fix_webhook.py::"
            "test_signature_rejects_a_well_formed_incorrect_mac",
        ),
    ],
)
def test_forced_crypto_failure_output_redacts_tokens(
    tmp_path: Path, mode: str, selection: str
) -> None:
    root = Path(__file__).resolve().parents[3]
    token = Redacted.random()
    signature = Redacted("sha256=" + secrets.token_hex(32))
    plugin = tmp_path / "force_failure.py"
    plugin.write_text(
        """import os
from uuid import UUID
import pytest
from tests.sensitive import Redacted

@pytest.hookimpl(tryfirst=True)
def pytest_runtest_call(item):
    mode = os.environ["PROBE_MODE"]
    if mode.startswith("csrf-"):
        item.module.Redacted.random = classmethod(
            lambda cls, *args, **kwargs: cls(os.environ["PROBE_TOKEN"])
        )
        item.module.csrf_matches = lambda *args, **kwargs: mode == "csrf-calls"
    else:
        item.module._signature = lambda *args, **kwargs: Redacted(os.environ["PROBE_SIGNATURE"])
        item.module.webhook.verify_webhook_signature = lambda *args, **kwargs: UUID(int=0)
""",
        encoding="utf-8",
    )
    env = {
        key: os.environ[key]
        for key in ("PATH", "HOME", "LANG", "LC_ALL", "LD_LIBRARY_PATH")
        if key in os.environ
    }
    env.update(
        {
            "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
            "PYTHONPATH": os.pathsep.join((str(tmp_path), str(root / "backend"))),
            "PROBE_MODE": mode,
            "PROBE_TOKEN": token.reveal(),
            "PROBE_SIGNATURE": signature.reveal(),
        }
    )
    result = subprocess.run(  # noqa: S603 - fixed interpreter, plugin and selected tests
        [
            sys.executable,
            "-m",
            "pytest",
            "-c",
            str(root / "pyproject.toml"),
            "-q",
            "-p",
            "force_failure",
            selection,
        ],
        cwd=root,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    output = result.stdout + result.stderr
    assert_not_disclosed("Forced pytest failure output", output, token, signature)
    assert result.returncode == 1
    assert selection.rsplit("::", 1)[1] in output
    assert "FAILED " in output
    assert "AssertionError" in output or "assert False" in output
