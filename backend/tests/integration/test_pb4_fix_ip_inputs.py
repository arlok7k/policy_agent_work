"""Ambiguous address encodings must fail at the HTTP boundary as well as the evaluator."""

import pytest
from sqlalchemy import create_engine, text

from tests.integration.conftest import PB2API


@pytest.mark.parametrize(
    "address",
    [
        134744072,
        2130706433,
        True,
        "0x08080808",
        "010.010.010.010",
        "8.8.8.8.",
        "2001:4860:4860::8888%eth0",
        "::ffff:8.8.8.8%eth0",
    ],
)
def test_http_rejects_ambiguous_ip_without_persisting_action(
    pb2_api: PB2API, address: object
) -> None:
    headers = pb2_api.login("analyst")
    owner = create_engine(pb2_api.database_url, hide_parameters=True)
    try:
        with owner.begin() as db:
            incident = db.execute(
                text("INSERT INTO incidents (title) VALUES ('IP test') RETURNING id")
            ).scalar_one()
        pb2_api.client.cookies.clear()
        result = pb2_api.client.post(
            "/api/response/actions",
            headers=headers,
            json={
                "incident_id": str(incident),
                "action_type": "firewall_drop",
                "target": {"agent_id": "004", "ip": address},
                "params": {},
                "mode": "automatic",
            },
        )
        assert result.status_code == 422
        with owner.connect() as db:
            assert db.execute(text("SELECT count(*) FROM response_actions")).scalar_one() == 0
    finally:
        owner.dispose()
