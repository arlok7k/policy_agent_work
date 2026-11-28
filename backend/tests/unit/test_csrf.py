"""CSRF comparison requires the submitted pair and the session-bound digest."""

import hmac
import secrets

import pytest
from pydantic import SecretStr

from app.auth import csrf
from app.auth.csrf import csrf_matches
from app.core.security import credential_digest
from tests.sensitive import Redacted, reveal


def test_csrf_requires_matching_cookie_header_and_stored_digest() -> None:
    key = SecretStr(secrets.token_urlsafe(48))
    legitimate = Redacted.random()
    forged = Redacted.random()
    stored = credential_digest(key, "csrf", legitimate.reveal())

    def matches(cookie: Redacted | str | None, header: Redacted | str | None) -> bool:
        return csrf_matches(key, stored, reveal(cookie), reveal(header))

    assert matches(legitimate, legitimate)
    assert not matches(None, legitimate)
    assert not matches(legitimate, None)
    assert not matches(legitimate, forged)
    assert not matches(forged, forged)
    assert not matches("\ud800", "\ud800")


def test_csrf_uses_constant_time_comparisons_for_both_checks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret = SecretStr(Redacted.random(48).reveal())
    token = Redacted.random()
    stored = credential_digest(secret, "csrf", token.reveal())
    original = hmac.compare_digest
    calls: list[tuple[type, type, int, int]] = []

    def spy(left: bytes, right: bytes) -> bool:
        calls.append((type(left), type(right), len(left), len(right)))
        return original(left, right)

    monkeypatch.setattr(csrf.hmac, "compare_digest", spy)
    matched = csrf_matches(secret, stored, token.reveal(), token.reveal())
    token_length = len(token.reveal())
    assert matched
    # Compare the shapes, never the secret token or digest values.
    assert calls == [
        (bytes, bytes, token_length, token_length),
        (bytes, bytes, 32, 32),
    ]
