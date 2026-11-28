"""Independent role, level and transition matrix for the legacy response API."""

from typing import Any
from uuid import UUID

from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session

from app.auth.legacy_policy import load_legacy_policy
from app.core.pb3_config import load_pb3_settings
from app.response.execution import execute_approved
from tests.integration.conftest import PB2API

# Deliberately independent of the application catalog and authorization policy.
CASES = (
    ("advisory", 0, {"value": "review"}, {"message": "Review"}, None, "advised"),
    ("ioc_add", 1, {"value": "indicator"}, {}, None, "approved"),
    ("firewall_drop", 2, {"agent_id": "004", "ip": "8.8.8.8"}, {}, "manual", "pending_approval"),
    ("isolate_host", 3, {"agent_id": "004", "ip": "8.8.8.8"}, {}, None, "pending_approval"),
    ("permanent_block", 3, {"agent_id": "004", "ip": "8.8.8.8"}, {}, None, "pending_approval"),
)


def test_response_role_level_transition_matrix(pb2_api: PB2API, runtime_url: str) -> None:
    client = pb2_api.client
    headers = {role: pb2_api.login(role) for role in ("analyst", "senior", "admin")}
    owner = create_engine(pb2_api.database_url, hide_parameters=True)
    runtime = create_engine(runtime_url, hide_parameters=True)
    try:
        with owner.begin() as db:
            incident = db.execute(
                text("INSERT INTO incidents (title) VALUES ('role level matrix') RETURNING id")
            ).scalar_one()

        def create(actor: str, case: tuple[Any, ...]) -> dict[str, Any]:
            name, level, target, params, mode, initial = case
            body: dict[str, Any] = {
                "incident_id": str(incident),
                "action_type": name,
                "target": target,
                "params": params,
            }
            if mode is not None:
                body["mode"] = mode
            client.cookies.clear()
            response = client.post("/api/response/actions", headers=headers[actor], json=body)
            assert response.status_code == 201, (actor, name, response.status_code)
            value = response.json()
            assert (value["level"], value["status"]) == (level, initial)
            assert value["requested_by"] == str(pb2_api.accounts[actor].id)
            return value

        def post(action: str, operation: str, actor: str) -> Any:
            client.cookies.clear()
            return client.post(
                f"/api/response/actions/{action}/{operation}", headers=headers[actor], json={}
            )

        for case in CASES:
            name, level, _, _, _, initial = case
            for actor in headers:
                # Every legacy role may request each documented level.
                create(actor, case)
                for decision in ("approve", "reject"):
                    action = create("analyst", case)
                    response = post(action["id"], decision, actor)
                    expected = (
                        403
                        if actor == "analyst"
                        else (200 if initial == "pending_approval" else 409)
                    )
                    assert response.status_code == expected, (
                        actor,
                        name,
                        decision,
                        response.status_code,
                    )
                    if expected == 200:
                        assert (
                            response.json()["status"]
                            == {"approve": "approved", "reject": "rejected"}[decision]
                        )

                action = create("analyst", case)
                if initial == "pending_approval":
                    assert post(action["id"], "approve", "admin").status_code == 200
                if level > 0:
                    with Session(runtime) as db, db.begin():
                        assert (
                            execute_approved(
                                db, UUID(action["id"]), load_legacy_policy(), load_pb3_settings()
                            )
                            == "executed"
                        )
                response = post(action["id"], "rollback", actor)
                reversible = name in {"firewall_drop", "isolate_host"}
                expected = 403 if actor == "analyst" else (202 if reversible else 409)
                assert response.status_code == expected, (
                    actor,
                    name,
                    "rollback",
                    response.status_code,
                )
                with owner.connect() as db:
                    rollback_commands = db.execute(
                        text(
                            "SELECT count(*) FROM executed_commands "
                            "WHERE action_id=:id AND phase='rollback'"
                        ),
                        {"id": UUID(action["id"])},
                    ).scalar_one()
                assert rollback_commands == 0
                if expected == 202:
                    assert response.json()["rollback_requested_by"] == str(
                        pb2_api.accounts[actor].id
                    )

        # The switch is a separate operation: no level or caller may implicitly elevate it.
        for actor in headers:
            for engaged in (True, False):
                client.cookies.clear()
                response = client.post(
                    "/api/response/kill-switch", headers=headers[actor], json={"engaged": engaged}
                )
                assert response.status_code == (403 if actor == "analyst" else 200)
                if actor != "analyst":
                    assert response.json()["engaged"] is engaged
    finally:
        owner.dispose()
        runtime.dispose()
