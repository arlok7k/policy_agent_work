"""Enforce exact overall and security-area floors on a complete coverage JSON report."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FLOORS = {"overall": 93, "auth": 95, "response": 90, "webhook": 93}


class CoverageError(ValueError):
    """The report is incomplete or cannot be safely interpreted."""


@dataclass(frozen=True)
class Result:
    covered: int
    total: int
    floor: int

    @property
    def passed(self) -> bool:
        # Integer arithmetic prevents rounding 94.99% up to a 95% floor.
        return self.covered * 100 >= self.floor * self.total

    @property
    def percent(self) -> float:
        return 100 * self.covered / self.total


def _counts(entry: object) -> tuple[int, int]:
    if not isinstance(entry, dict) or not isinstance(entry.get("summary"), dict):
        raise CoverageError("Missing file coverage summary")
    summary = entry["summary"]
    counts = []
    for key in ("covered_lines", "num_statements", "covered_branches", "num_branches"):
        value = summary.get(key)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise CoverageError(f"Invalid coverage count: {key}")
        counts.append(value)
    covered_lines, statements, covered_branches, branches = counts
    if covered_lines > statements or covered_branches > branches:
        raise CoverageError("Covered opportunities exceed the total")
    return covered_lines + covered_branches, statements + branches


def evaluate(report: object, root: Path = ROOT) -> dict[str, Result]:
    """Validate source completeness and return branch-weighted gate results."""
    if not isinstance(report, dict):
        raise CoverageError("Coverage report must be an object")
    meta = report.get("meta")
    if not isinstance(meta, dict) or meta.get("branch_coverage") is not True:
        raise CoverageError("Branch coverage is required")
    files = report.get("files")
    if not isinstance(files, dict) or any(not isinstance(path, str) for path in files):
        raise CoverageError("Coverage file map is invalid")

    app = root / "backend/app"
    expected = {path.relative_to(root).as_posix() for path in app.rglob("*.py") if path.is_file()}
    if not expected or "backend/app/alerts/webhook.py" not in expected:
        raise CoverageError("Application source tree or webhook file is missing")
    missing = expected - files.keys()
    extra = files.keys() - expected
    if missing or extra:
        raise CoverageError(
            f"Coverage source mismatch; missing={sorted(missing)}, extra={sorted(extra)}"
        )

    counts: dict[str, list[int]] = {name: [0, 0] for name in FLOORS}
    for path, entry in files.items():
        covered, total = _counts(entry)
        groups = ["overall"]
        if path.startswith("backend/app/auth/"):
            groups.append("auth")
        if path.startswith("backend/app/response/"):
            groups.append("response")
        if path == "backend/app/alerts/webhook.py":
            groups.append("webhook")
        for name in groups:
            counts[name][0] += covered
            counts[name][1] += total

    results: dict[str, Result] = {}
    for name, floor in FLOORS.items():
        covered, total = counts[name]
        if total == 0:
            raise CoverageError(f"No measurable coverage for {name}")
        results[name] = Result(covered, total, floor)
    return results


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path, help="coverage.py JSON report")
    args = parser.parse_args()
    try:
        report = json.loads(args.report.read_text(encoding="utf-8"))
        results = evaluate(report, ROOT)
    except (OSError, ValueError) as error:
        print(f"Coverage gate error: {error}", file=sys.stderr)
        return 1
    for name, result in results.items():
        status = "PASS" if result.passed else "FAIL"
        print(
            f"{name}: {result.percent:.2f}% ({result.covered}/{result.total}), "
            f"floor {result.floor}% — {status}"
        )
    return 0 if all(result.passed for result in results.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
