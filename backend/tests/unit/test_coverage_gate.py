"""Coverage enforcement rejects missing data and enforces each exact floor."""

import json
import sys
from pathlib import Path

import pytest


@pytest.fixture
def coverage_report(tmp_path: Path) -> tuple[Path, dict[str, object]]:
    paths = (
        "backend/app/auth/security.py",
        "backend/app/response/rules.py",
        "backend/app/alerts/webhook.py",
        "backend/app/core/other.py",
    )
    for path in paths:
        source = tmp_path / path
        source.parent.mkdir(parents=True, exist_ok=True)
        source.write_text("# test-only source\n", encoding="utf-8")

    def summary(covered: int) -> dict[str, int]:
        return {
            "num_statements": 90,
            "covered_lines": covered - 10,
            "num_branches": 10,
            "covered_branches": 10,
        }

    files = {
        path: {"summary": summary(covered)}
        for path, covered in zip(paths, (95, 90, 93, 94), strict=True)
    }
    return tmp_path, {"meta": {"branch_coverage": True}, "files": files}


def test_make_and_ci_wire_the_backend_coverage_gate() -> None:
    makefile = Path("Makefile").read_text(encoding="utf-8")
    workflow = Path(".github/workflows/ci.yml").read_text(encoding="utf-8")
    assert "--cov=app" in makefile and "--cov-branch" in makefile
    assert "--cov-fail-under=93" in makefile
    assert "scripts.check_coverage" in makefile
    assert "scripts/ci_isolated_checks.py" in workflow


def test_exact_floors_pass_and_display_branch_weighted_coverage(
    coverage_report: tuple[Path, dict[str, object]],
) -> None:
    from scripts.check_coverage import evaluate

    root, report = coverage_report
    results = evaluate(report, root)
    assert {name: item.floor for name, item in results.items()} == {
        "overall": 93,
        "auth": 95,
        "response": 90,
        "webhook": 93,
    }
    assert all(item.passed for item in results.values())
    assert (results["overall"].covered, results["overall"].total) == (372, 400)


@pytest.mark.parametrize(
    ("path", "target"),
    [
        ("backend/app/auth/security.py", "auth"),
        ("backend/app/response/rules.py", "response"),
        ("backend/app/alerts/webhook.py", "webhook"),
        ("backend/app/core/other.py", "overall"),
    ],
)
def test_below_each_floor_fails_even_if_other_packages_pass(
    coverage_report: tuple[Path, dict[str, object]], path: str, target: str
) -> None:
    from scripts.check_coverage import evaluate

    root, report = coverage_report
    files = report["files"]
    assert isinstance(files, dict)
    files[path]["summary"]["covered_lines"] -= 1
    assert not evaluate(report, root)[target].passed


def test_rounding_cannot_make_a_subthreshold_package_pass(
    coverage_report: tuple[Path, dict[str, object]],
) -> None:
    from scripts.check_coverage import evaluate

    root, report = coverage_report
    files = report["files"]
    assert isinstance(files, dict)
    files["backend/app/auth/security.py"]["summary"] = {
        "num_statements": 9990,
        "covered_lines": 9499,
        "num_branches": 10,
        "covered_branches": 0,
    }
    auth = evaluate(report, root)["auth"]
    assert auth.covered == 9499 and auth.total == 10000
    assert not auth.passed  # 94.99%, not the 95% floor.


def test_cli_prints_results_and_returns_nonzero_for_any_failed_floor(
    coverage_report: tuple[Path, dict[str, object]],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from scripts import check_coverage

    root, report = coverage_report
    path = root / "coverage.json"
    path.write_text(json.dumps(report), encoding="utf-8")
    monkeypatch.setattr(check_coverage, "ROOT", root)
    monkeypatch.setattr(sys, "argv", ["check_coverage", str(path)])
    assert check_coverage.main() == 0
    assert "auth: 95.00%" in capsys.readouterr().out
    files = report["files"]
    assert isinstance(files, dict)
    files["backend/app/auth/security.py"]["summary"]["covered_lines"] -= 1
    path.write_text(json.dumps(report), encoding="utf-8")
    assert check_coverage.main() == 1
    output = capsys.readouterr().out
    assert "auth: 94.00%" in output and "FAIL" in output
    path.write_text("invalid JSON", encoding="utf-8")
    assert check_coverage.main() == 1
    assert "Coverage gate error" in capsys.readouterr().err


@pytest.mark.parametrize("broken", ["no_branch", "missing_file", "bad_counts", "empty_file"])
def test_incomplete_or_invalid_coverage_report_fails_closed(
    coverage_report: tuple[Path, dict[str, object]], broken: str
) -> None:
    from scripts.check_coverage import CoverageError, evaluate

    root, report = coverage_report
    files = report["files"]
    assert isinstance(files, dict)
    if broken == "no_branch":
        report["meta"] = {"branch_coverage": False}
    elif broken == "missing_file":
        del files["backend/app/response/rules.py"]
    elif broken == "bad_counts":
        files["backend/app/auth/security.py"]["summary"]["covered_lines"] = 91
    else:
        files["backend/app/alerts/webhook.py"]["summary"] = {
            "num_statements": 0,
            "covered_lines": 0,
            "num_branches": 0,
            "covered_branches": 0,
        }
    with pytest.raises(CoverageError):
        evaluate(report, root)
