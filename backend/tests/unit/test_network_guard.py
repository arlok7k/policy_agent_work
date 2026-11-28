"""The no-network connector guard must cover native sockets and asyncio."""

import _socket
import asyncio
import socket
from pathlib import Path

import pytest

from tests.network_guard import install_network_guard


def test_guard_blocks_native_socket_module(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    attempts: list[str] = []
    install_network_guard(monkeypatch, attempts)
    with pytest.raises(AssertionError, match="network"):
        raw = _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM)
        try:
            raw.connect(str(tmp_path / "no-listener.sock"))
        finally:
            raw.close()
    assert attempts


def test_guard_blocks_asyncio_using_a_preexisting_native_socket(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # Create the loop and its local control socket before installing the guard.
    loop = asyncio.new_event_loop()
    raw = _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM)
    raw.setblocking(False)
    attempts: list[str] = []
    try:
        install_network_guard(monkeypatch, attempts)
        with pytest.raises(AssertionError, match="network"):
            loop.run_until_complete(loop.sock_connect(raw, str(tmp_path / "no-listener.sock")))
        assert attempts
    finally:
        raw.close()
        loop.close()


def test_guard_blocks_preexisting_python_socket(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    raw = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    attempts: list[str] = []
    try:
        install_network_guard(monkeypatch, attempts)
        with pytest.raises(AssertionError, match="network"):
            raw.connect(str(tmp_path / "no-listener.sock"))
        assert attempts == ["socket"]
    finally:
        raw.close()


def test_guard_blocks_asyncio_connection_helpers(monkeypatch: pytest.MonkeyPatch) -> None:
    loop = asyncio.new_event_loop()
    attempts: list[str] = []
    try:
        install_network_guard(monkeypatch, attempts)
        with pytest.raises(AssertionError, match="network"):
            asyncio.open_connection("127.0.0.1", 1)
        with pytest.raises(AssertionError, match="network"):
            loop.create_connection(lambda: None, "127.0.0.1", 1)
        assert len(attempts) == 2
    finally:
        loop.close()


def test_guard_blocks_python_socket_helpers(monkeypatch: pytest.MonkeyPatch) -> None:
    attempts: list[str] = []
    install_network_guard(monkeypatch, attempts)
    with pytest.raises(AssertionError, match="network"):
        socket.create_connection(("127.0.0.1", 1))
    with pytest.raises(AssertionError, match="network"):
        _socket.getaddrinfo("127.0.0.1", 1)
    assert len(attempts) == 2
