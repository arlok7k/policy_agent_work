"""Run a small, explicit security mutation suite in disposable source copies.

This is a curated set of real source/data mutations, not the reviewer's
unpublished mutant set. Run with the same explicitly disposable test services
and network isolation used for the normal backend checks. A baseline mode can
record survivors; CI fails on survivors, invalid mutations, or test errors.
Invoke as ``python -m scripts.security_mutations`` from the repository root.
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

from scripts.ci_isolated_checks import _assert_no_ip_routing

ROOT = Path(__file__).resolve().parents[1]


@dataclass(frozen=True)
class Mutant:
    name: str
    group: str
    path: str
    before: str
    after: str


MUTANTS = (
    Mutant(
        "hmac-bypass",
        "hmac",
        "backend/app/alerts/webhook.py",
        "if not hmac.compare_digest(expected, bytes.fromhex(matched.group(1))):",
        "if False:",
    ),
    Mutant(
        "hmac-not-constant-time",
        "hmac",
        "backend/app/alerts/webhook.py",
        "hmac.compare_digest(expected, bytes.fromhex(matched.group(1)))",
        "(expected == bytes.fromhex(matched.group(1)))",
    ),
    Mutant(
        "hmac-no-clock-skew",
        "hmac",
        "backend/app/alerts/webhook.py",
        "or abs(time.time() - int(timestamp)) > skew",
        "or False",
    ),
    Mutant(
        "hmac-noncanonical-id",
        "hmac",
        "backend/app/alerts/webhook.py",
        "str(identifier) != event_id or ",
        "",
    ),
    Mutant(
        "hmac-no-replay-reservation",
        "hmac",
        "backend/app/alerts/webhook.py",
        "nx=True,",
        "nx=False,",
    ),
    Mutant(
        "csrf-cookie-not-constant-time",
        "csrf",
        "backend/app/auth/csrf.py",
        "hmac.compare_digest(cookie_bytes, header_bytes)",
        "(cookie_bytes == header_bytes)",
    ),
    Mutant(
        "csrf-digest-not-constant-time",
        "csrf",
        "backend/app/auth/csrf.py",
        "hmac.compare_digest(expected_digest, digest)",
        "(expected_digest == digest)",
    ),
    Mutant(
        "csrf-ignore-session-binding",
        "csrf",
        "backend/app/auth/csrf.py",
        "return hmac.compare_digest(expected_digest, digest)",
        "return True",
    ),
    Mutant(
        "safeguard-ignore-mapped-ipv4",
        "safeguards",
        "backend/app/response/safeguards.py",
        "addresses += (address.ipv4_mapped,)",
        "pass  # mutation: ignore mapped IPv4",
    ),
    Mutant(
        "safeguard-unprotect-private-ip",
        "safeguards",
        "backend/app/response/safeguards.py",
        '        "10.0.0.0/8",\n',
        "",
    ),
    Mutant(
        "safeguard-ignore-shell-meta",
        "safeguards",
        "backend/app/response/safeguards.py",
        "char in _SHELL_META",
        "False",
    ),
    Mutant(
        "safeguard-ignore-invalid-rule",
        "safeguards",
        "backend/app/response/safeguards.py",
        'elif kind != "shell" or value != "baseline":',
        "elif False:",
    ),
    Mutant(
        "authorization-bypass-role",
        "authorization",
        "backend/app/auth/roles.py",
        "if identity.role not in allowed:",
        "if False:",
    ),
    Mutant(
        "authorization-missing-operation",
        "authorization",
        "backend/app/auth/roles.py",
        "if not roles:\n        raise Unavailable()",
        "if False:\n        raise Unavailable()",
    ),
    Mutant(
        "authorization-expand-rollback",
        "authorization",
        "backend/app/auth/legacy_roles.json",
        '"response_rollback": ["senior_analyst", "admin"]',
        '"response_rollback": ["analyst", "senior_analyst", "admin"]',
    ),
)


def _copy(root: Path) -> None:
    for name in ("backend", "scripts", "policy_agent_work"):
        shutil.copytree(
            ROOT / name, root / name, ignore=shutil.ignore_patterns("__pycache__", "*.pyc")
        )
    for name in ("alembic.ini", "pyproject.toml", "openapi.host.json"):
        shutil.copy2(ROOT / name, root / name)


def _selection(root: Path, group: str) -> list[str]:
    if group == "hmac":
        files = ["backend/tests/integration/test_webhook.py"]
        if (root / "backend/tests/unit/test_pb4_fix_webhook.py").exists():
            files.append("backend/tests/unit/test_pb4_fix_webhook.py")
        return [*files, "-k", "signature or replay"]
    return {
        "csrf": ["backend/tests/unit/test_csrf.py"],
        "safeguards": ["backend/tests/unit/test_response_safeguards.py"],
        "authorization": ["backend/tests/unit/test_roles.py"],
    }[group]


def _pytest(root: Path, group: str) -> str:
    command = [sys.executable, "-m", "pytest", "-q", *_selection(root, group)]
    print("\n$", " ".join(command), flush=True)
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    try:
        result = subprocess.run(  # noqa: S603
            command,
            cwd=root,
            env=env,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=180,
            check=False,
        )
    except subprocess.TimeoutExpired as error:
        print(error.stdout or "", flush=True)
        print("ERROR: mutation test timed out", flush=True)
        return "error"
    print(result.stdout, flush=True)
    # A skipped/xfail suite or no collected tests cannot substantiate a result.
    if re.search(r"\b\d+ (?:skipped|xfailed|xpassed)\b", result.stdout):
        return "error"
    if result.returncode == 0 and re.search(r"\b[1-9]\d* passed\b", result.stdout):
        return "passed"
    if (
        result.returncode == 1
        and "FAILED " in result.stdout
        and "ERROR " not in result.stdout
        and re.search(r"\b[1-9]\d* failed\b", result.stdout)
    ):
        return "failed"
    return "error"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--allow-survivors", action="store_true", help="report a baseline without failing"
    )
    args = parser.parse_args()
    if any(
        os.environ.get(name) != "1"
        for name in (
            "TEST_DATABASE_DISPOSABLE",
            "TEST_PG_CLUSTER_DISPOSABLE",
            "TEST_REDIS_DISPOSABLE",
        )
    ):
        parser.error("mutation tests require disposable database, cluster and Redis services")
    _assert_no_ip_routing()
    with tempfile.TemporaryDirectory(prefix="security-mutations-") as temporary:
        root = Path(temporary) / "source"
        root.mkdir()
        _copy(root)
        for group in ("hmac", "csrf", "safeguards", "authorization"):
            print(f"\nPreflight: {group}", flush=True)
            if _pytest(root, group) != "passed":
                print(f"ERROR: unmutated {group} tests did not pass", flush=True)
                return 2
        results: dict[str, str] = {}
        for mutant in MUTANTS:
            path = root / mutant.path
            original = path.read_text(encoding="utf-8")
            if original.count(mutant.before) != 1:
                print(f"ERROR: {mutant.name} did not match exactly once", flush=True)
                results[mutant.name] = "error"
                continue
            try:
                path.write_text(original.replace(mutant.before, mutant.after, 1), encoding="utf-8")
                print(f"\nMutant: {mutant.name}", flush=True)
                outcome = _pytest(root, mutant.group)
            finally:
                path.write_text(original, encoding="utf-8")
            results[mutant.name] = {"passed": "SURVIVED", "failed": "KILLED", "error": "error"}[
                outcome
            ]
            print(f"{mutant.name}: {results[mutant.name]}", flush=True)
    print("\nMutation summary:", flush=True)
    for name, result in results.items():
        print(f"  {name}: {result}", flush=True)
    survivors = sum(result == "SURVIVED" for result in results.values())
    errors = sum(result == "error" for result in results.values())
    killed = len(results) - survivors - errors
    print(
        f"{len(results)} mutants: {killed} killed, {survivors} survived, {errors} errors",
        flush=True,
    )
    return 1 if errors or (survivors and not args.allow_survivors) else 0


if __name__ == "__main__":
    raise SystemExit(main())
