"""Cross-source account-lockout denial-of-service regression."""

from ipaddress import ip_address
from uuid import UUID

from fastapi.testclient import TestClient

from app.auth.service import AuthFailure, LoginSuccess, login
from app.main import app
from tests.sensitive import Redacted

pytest_plugins = ("tests.integration.test_authentication",)


def test_failures_from_other_ips_do_not_block_legitimate_login(
    client: TestClient, account: dict[str, str | UUID | Redacted]
) -> None:
    settings = app.state.settings.model_copy(update={"login_failure_limit": 2})
    factory = app.state.session_factory
    password = account["password"]
    assert isinstance(password, Redacted)
    wrong = Redacted.random()

    for address in ("198.51.100.11", "198.51.100.12"):
        with factory() as db:
            outcome = login(
                db,
                settings,
                app.state.passwords,
                str(account["username"]),
                wrong.reveal(),
                ip_address(address),
                None,
            )
        assert outcome is AuthFailure.INVALID

    with factory() as db:
        legitimate = login(
            db,
            settings,
            app.state.passwords,
            str(account["username"]),
            password.reveal(),
            ip_address("198.51.100.20"),
            None,
        )
    assert isinstance(legitimate, LoginSuccess), f"Legitimate login was blocked: {legitimate}"
