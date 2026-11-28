"""Webhook MAC verification binds the exact authenticated wire representation."""

import hmac
import time
from uuid import UUID, uuid4

import pytest
from pydantic import SecretStr

from app.alerts import webhook
from app.core.exceptions import Unauthenticated
from tests.sensitive import Redacted


def _signature(secret: SecretStr, timestamp: str, event_id: str, body: bytes) -> Redacted:
    signed = timestamp.encode("ascii") + b"." + event_id.encode("ascii") + b"." + body
    digest = hmac.digest(secret.get_secret_value().encode("utf-8"), signed, "sha256")
    return Redacted("sha256=" + digest.hex())


def test_signature_rejects_a_well_formed_incorrect_mac() -> None:
    secret = SecretStr(Redacted.random(48).reveal())
    event_id, timestamp, body = str(uuid4()), str(int(time.time())), b"original payload"
    signature = _signature(secret, timestamp, event_id, body)
    replacement = "0" if signature.reveal()[7] != "0" else "1"
    forged = Redacted("sha256=" + replacement + signature.reveal()[8:])
    verified = webhook.verify_webhook_signature(
        secret, timestamp, event_id, signature.reveal(), body, skew=60
    )
    assert verified == UUID(event_id)
    with pytest.raises(Unauthenticated):
        webhook.verify_webhook_signature(
            secret, timestamp, event_id, forged.reveal(), body, skew=60
        )


def test_signature_binds_timestamp_id_and_body_independently() -> None:
    secret = SecretStr(Redacted.random(48).reveal())
    event_id, timestamp, body = str(uuid4()), str(int(time.time())), b"original payload"
    signature = _signature(secret, timestamp, event_id, body)
    tampered = (
        (str(int(timestamp) + 1), event_id, body),
        (timestamp, str(uuid4()), body),
        (timestamp, event_id, body + b"!"),
    )
    for stamp, identifier, content in tampered:
        with pytest.raises(Unauthenticated):
            webhook.verify_webhook_signature(
                secret, stamp, identifier, signature.reveal(), content, skew=60
            )


@pytest.mark.parametrize("form", ["uppercase", "compact", "braces", "urn"])
def test_signature_rejects_noncanonical_ids_even_when_correctly_signed(form: str) -> None:
    # Construct a deterministic UUID rather than embedding a secret-like hex string.
    identifier = UUID(int=10)
    canonical = str(identifier)
    event_id = {
        "uppercase": canonical.upper(),
        "compact": identifier.hex,
        "braces": f"{{{canonical}}}",
        "urn": f"urn:uuid:{canonical}",
    }[form]
    assert event_id != canonical
    secret = SecretStr(Redacted.random(48).reveal())
    timestamp, body = str(int(time.time())), b"original payload"
    signature = _signature(secret, timestamp, event_id, body)
    with pytest.raises(Unauthenticated):
        webhook.verify_webhook_signature(
            secret, timestamp, event_id, signature.reveal(), body, skew=60
        )


def test_signature_uses_constant_time_digest_comparison(monkeypatch: pytest.MonkeyPatch) -> None:
    secret = SecretStr(Redacted.random(48).reveal())
    event_id, timestamp, body = str(uuid4()), str(int(time.time())), b"original payload"
    signature = _signature(secret, timestamp, event_id, body)
    original = hmac.compare_digest
    calls: list[tuple[type, type, int, int]] = []

    def spy(left: bytes, right: bytes) -> bool:
        calls.append((type(left), type(right), len(left), len(right)))
        return original(left, right)

    monkeypatch.setattr(webhook.hmac, "compare_digest", spy)
    verified = webhook.verify_webhook_signature(
        secret, timestamp, event_id, signature.reveal(), body, skew=60
    )
    assert verified == UUID(event_id)
    # The test checks the primitive and byte lengths without printing the MAC.
    assert calls == [(bytes, bytes, 32, 32)]
