"""The deployment image installs a hashed runtime-only dependency closure."""

import re
import tomllib
from pathlib import Path

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name


def _locked(path: Path) -> dict[str, str]:
    entries: dict[str, str] = {}
    current: str | None = None
    hashes: set[str] = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        if line and not line[0].isspace() and not line.startswith("#"):
            if current is not None:
                assert current in hashes
            match = re.fullmatch(r"([A-Za-z0-9_.-]+)==([^\s\\]+)\s*\\", line)
            assert match is not None, f"Unexpected lock entry in {path}"
            current = str(canonicalize_name(match.group(1)))
            assert current not in entries
            entries[current] = match.group(2)
        elif line.strip().startswith("--hash=sha256:"):
            assert current is not None
            hashes.add(current)
    assert current is not None and current in hashes
    return entries


def test_runtime_lock_is_hashed_and_agrees_with_the_development_lock() -> None:
    runtime = _locked(Path("requirements-runtime.lock"))
    development = _locked(Path("requirements.lock"))
    assert runtime.items() <= development.items()
    project = tomllib.loads(Path("pyproject.toml").read_text(encoding="utf-8"))["project"]
    direct = {str(canonicalize_name(Requirement(item).name)) for item in project["dependencies"]}
    dev_only = {
        str(canonicalize_name(Requirement(item).name))
        for item in project["optional-dependencies"]["dev"]
    }
    assert direct <= runtime.keys()
    assert not (dev_only & runtime.keys())


def test_backend_image_uses_only_the_runtime_lock() -> None:
    dockerfile = Path("infra/Dockerfile.backend").read_text(encoding="utf-8")
    assert "COPY requirements-runtime.lock ./" in dockerfile
    assert "--require-hashes -r requirements-runtime.lock" in dockerfile
    assert "requirements.lock" not in dockerfile
    makefile = Path("Makefile").read_text(encoding="utf-8")
    assert "--constraint=requirements.lock" in makefile
    assert "--output-file=requirements-runtime.lock" in makefile
