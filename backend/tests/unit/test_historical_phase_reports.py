"""Reconstructed PB1/PB2 reports must distinguish historical evidence and unknowns."""

from pathlib import Path

import pytest


# Public Git object IDs are represented as integers, not credentials. Formatting
# them as 40 hex digits still checks every digit, including any leading zeroes.
@pytest.mark.parametrize(
    ("name", "source", "head", "merge", "task", "count"),
    [
        (
            "PB1",
            "https://github.com/arlok7k/policy_agent_work/pull/1",
            format(0x31DE5B9B93B0FB94C81D19735A0B2E9DCD88ED44, "040x"),
            format(0xFA8B7268CFC3FC016DEB13E290D168861200B81E, "040x"),
            "PB1-T01",
            "131 passed",
        ),
        (
            "PB2",
            "https://github.com/arlok7k/policy_agent_work/pull/2",
            format(0x84217D411E57B3D0912AE849F994AC783EA469A4, "040x"),
            format(0xE11C1F06A68E3410E9BBCF4D0F945DD3C655783E, "040x"),
            "PB2-T01",
            "235 passed",
        ),
    ],
)
def test_report_has_sources_historical_scope_and_unrecoverable_evidence(
    name: str, source: str, head: str, merge: str, task: str, count: str
) -> None:
    path = Path(f"docs/governance/{name}_PHASE_REPORT.md")
    text = path.read_text(encoding="utf-8")
    assert source in text and head in text and merge in text
    assert task in text and count in text
    assert "not recoverable" in text.lower()
    assert "historical" in text.lower()
    assert "not approved" in text.lower()
    assert "R-17" in text and "DR-054" in text
