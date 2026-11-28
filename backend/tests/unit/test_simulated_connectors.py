"""Simulated connector calls cannot initiate a socket connection or shell command."""

from collections.abc import Iterator
from typing import Any, cast
from uuid import UUID, uuid4

import pytest
from sqlalchemy.orm import Session

from app.connectors.base import AutomationHalted, ConnectorRefused, SafeguardRefused
from app.connectors.internal import InternalConnector
from app.connectors.simulated_wazuh import SimulatedWazuhConnector
from app.response.catalog import CATALOG
from app.response.models import ExecutedCommand, ResponseAction
from app.response.rules import SafetySnapshot
from app.response.safeguards import SafeguardRule
from tests.network_guard import install_network_guard


@pytest.fixture(autouse=True)
def refuse_network(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    attempts: list[str] = []
    install_network_guard(monkeypatch, attempts)
    yield
    # A connector must not hide a blocked attempt by catching the exception.
    assert attempts == []


class RecordingSession:
    def __init__(self) -> None:
        self.records: list[ExecutedCommand] = []

    def add(self, record: ExecutedCommand) -> None:
        self.records.append(record)


def _action(
    name: str,
    *,
    level: int,
    mode: str,
    requester: UUID,
    target: dict[str, Any],
    params: dict[str, Any],
    decided_by: UUID | None = None,
    status: str = "executing",
) -> ResponseAction:
    return ResponseAction(
        id=uuid4(),
        incident_id=uuid4(),
        action_type=name,
        target=target,
        params=params,
        level=level,
        approval_mode=mode,
        status=status,
        requested_by=requester,
        decided_by=decided_by,
        ttl_seconds=3600 if level == 2 else None,
    )


def test_both_connectors_make_no_socket_or_dns_attempt() -> None:
    actor = uuid4()
    sink = RecordingSession()
    db = cast(Session, sink)
    safety = SafetySnapshot(False, ())
    internal = _action(
        "notify",
        level=1,
        mode="automatic",
        requester=actor,
        target={"value": "analysts"},
        params={"message": "Review alert"},
    )
    wazuh = _action(
        "firewall_drop",
        level=2,
        mode="automatic",
        requester=actor,
        target={"agent_id": "004", "ip": "8.8.8.8"},
        params={},
    )
    first = InternalConnector().execute(
        db, internal, phase="execute", initiator=f"user:{actor}", automated=True, safety=safety
    )
    second = SimulatedWazuhConnector().execute(
        db, wazuh, phase="execute", initiator=f"user:{actor}", automated=True, safety=safety
    )
    assert sink.records == [first, second]
    assert first.command == "notify" and first.connector == "internal" and first.simulated
    assert (
        second.command == "firewall_drop"
        and second.connector == "simulated_wazuh"
        and second.simulated
    )


CONNECTOR_CASES = [
    ("ioc_add", 1, "automatic", {"value": "example"}, {}, None),
    ("ioc_update", 1, "automatic", {"value": "example"}, {}, None),
    ("fp_mute", 1, "automatic", {"value": "example"}, {}, None),
    ("escalate", 1, "automatic", {"value": "analysts"}, {"message": "Review"}, None),
    ("notify", 1, "automatic", {"value": "analysts"}, {"message": "Review"}, None),
    ("firewall_drop", 2, "automatic", {"agent_id": "004", "ip": "8.8.8.8"}, {}, "firewall_allow"),
    ("firewall_drop", 2, "manual", {"agent_id": "004", "ip": "8.8.8.8"}, {}, "firewall_allow"),
    ("firewall_allow", 2, "automatic", {"agent_id": "004", "ip": "8.8.8.8"}, {}, "firewall_drop"),
    ("firewall_allow", 2, "manual", {"agent_id": "004", "ip": "8.8.8.8"}, {}, "firewall_drop"),
    ("isolate_host", 3, "manual", {"agent_id": "004", "ip": "8.8.8.8"}, {}, "release_host"),
    ("permanent_block", 3, "manual", {"agent_id": "004", "ip": "8.8.8.8"}, {}, None),
]


@pytest.mark.parametrize(("name", "level", "mode", "target", "params", "reverse"), CONNECTOR_CASES)
def test_each_simulated_operation_and_reverse_are_network_free(
    name: str,
    level: int,
    mode: str,
    target: dict[str, Any],
    params: dict[str, Any],
    reverse: str | None,
) -> None:
    requester, approver = uuid4(), uuid4()
    action = _action(
        name,
        level=level,
        mode=mode,
        requester=requester,
        decided_by=approver if mode == "manual" else None,
        target=target,
        params=params,
    )
    connector = InternalConnector() if level == 1 else SimulatedWazuhConnector()
    sink = RecordingSession()
    automatic = mode == "automatic"
    recorded = connector.execute(
        cast(Session, sink),
        action,
        phase="execute",
        initiator=f"user:{requester if automatic else approver}",
        automated=automatic,
        safety=SafetySnapshot(False, ()),
    )
    assert recorded.simulated is True
    assert recorded.command == ("firewall_drop" if name == "permanent_block" else name)
    if reverse is not None:
        action.status = "executed"
        action.rollback_requested_by = approver
        rolled_back = connector.execute(
            cast(Session, sink),
            action,
            phase="rollback",
            initiator=f"user:{approver}",
            automated=False,
            safety=SafetySnapshot(False, ()),
        )
        assert rolled_back.simulated is True and rolled_back.command == reverse
        ttl_rollback = connector.execute(
            cast(Session, sink),
            action,
            phase="rollback",
            initiator="service:test-ttl",
            automated=True,
            safety=SafetySnapshot(False, ()),
        )
        assert ttl_rollback.simulated is True and ttl_rollback.command == reverse
    assert len(sink.records) == (3 if reverse else 1)


def test_explicit_connector_coverage_tracks_the_catalog() -> None:
    expected = {(case[0], case[2]) for case in CONNECTOR_CASES}
    actual = {
        (definition.name, mode)
        for definition in CATALOG.values()
        if definition.requestable and definition.connector != "none"
        for mode in definition.modes
    }
    assert actual == expected


def test_unsafe_targets_injection_and_forged_attribution_are_refused() -> None:
    requester = uuid4()
    sink = RecordingSession()
    connector = SimulatedWazuhConnector()
    action = _action(
        "firewall_drop",
        level=2,
        mode="automatic",
        requester=requester,
        target={"agent_id": "000", "ip": "8.8.8.8"},
        params={},
    )
    db = cast(Session, sink)
    safety = SafetySnapshot(False, ())
    with pytest.raises(SafeguardRefused):
        connector.execute(
            db,
            action,
            phase="execute",
            initiator=f"user:{requester}",
            automated=True,
            safety=safety,
        )
    action.target = {"agent_id": "004", "ip": "10.0.0.5"}
    with pytest.raises(SafeguardRefused):
        connector.execute(
            db,
            action,
            phase="execute",
            initiator=f"user:{requester}",
            automated=True,
            safety=safety,
        )
    action.target = {"agent_id": "004", "ip": "8.8.8.8"}
    action.params = {"command": "; rm -rf"}
    with pytest.raises(SafeguardRefused):
        connector.execute(
            db,
            action,
            phase="execute",
            initiator=f"user:{requester}",
            automated=True,
            safety=safety,
        )
    action.params = {}
    with pytest.raises(ConnectorRefused):
        connector.execute(
            db, action, phase="execute", initiator=f"user:{uuid4()}", automated=True, safety=safety
        )
    extra = SafetySnapshot(False, (SafeguardRule("agent", "004"),))
    with pytest.raises(SafeguardRefused):
        connector.execute(
            db, action, phase="execute", initiator=f"user:{requester}", automated=True, safety=extra
        )
    assert sink.records == []


def test_kill_switch_blocks_automation_but_not_human_approved_or_manual_rollback() -> None:
    requester, approver = uuid4(), uuid4()
    sink = RecordingSession()
    db = cast(Session, sink)
    connector = SimulatedWazuhConnector()
    halted = SafetySnapshot(True, ())
    auto = _action(
        "firewall_drop",
        level=2,
        mode="automatic",
        requester=requester,
        target={"agent_id": "004", "ip": "8.8.8.8"},
        params={},
    )
    with pytest.raises(AutomationHalted):
        connector.execute(
            db, auto, phase="execute", initiator=f"user:{requester}", automated=True, safety=halted
        )
    manual = _action(
        "isolate_host",
        level=3,
        mode="manual",
        requester=requester,
        decided_by=approver,
        target={"agent_id": "004", "ip": "8.8.8.8"},
        params={},
    )
    command = connector.execute(
        db, manual, phase="execute", initiator=f"user:{approver}", automated=False, safety=halted
    )
    assert command.command == "isolate_host"
    auto.status = "executed"
    with pytest.raises(AutomationHalted):
        connector.execute(
            db, auto, phase="rollback", initiator="service:ttl-test", automated=True, safety=halted
        )
    auto.rollback_requested_by = approver
    command = connector.execute(
        db, auto, phase="rollback", initiator=f"user:{approver}", automated=False, safety=halted
    )
    assert command.command == "firewall_allow"
    assert len(sink.records) == 2


def test_permanent_block_has_only_fixed_simulated_drop_command() -> None:
    requester, approver = uuid4(), uuid4()
    sink = RecordingSession()
    action = _action(
        "permanent_block",
        level=3,
        mode="manual",
        requester=requester,
        decided_by=approver,
        target={"agent_id": "004", "ip": "8.8.8.8"},
        params={},
    )
    command = SimulatedWazuhConnector().execute(
        cast(Session, sink),
        action,
        phase="execute",
        initiator=f"user:{approver}",
        automated=False,
        safety=SafetySnapshot(False, ()),
    )
    assert command.command == "firewall_drop" and command.simulated is True
    action.status = "executed"
    action.rollback_requested_by = approver
    with pytest.raises(ConnectorRefused):
        SimulatedWazuhConnector().execute(
            cast(Session, sink),
            action,
            phase="rollback",
            initiator=f"user:{approver}",
            automated=False,
            safety=SafetySnapshot(False, ()),
        )
