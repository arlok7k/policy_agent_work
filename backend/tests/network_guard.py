"""Test-only socket guard for simulated connectors.

Install before a connector can acquire sockets. This catches common Python,
_socket and asyncio entry points, but cannot interpose an already-retained native
socket or arbitrary system calls. The CI namespace independently disables IP
routing, not Unix sockets or inherited file descriptors; neither is a sandbox.
"""

import _socket
import asyncio
import asyncio.selector_events
import socket

import pytest


def install_network_guard(monkeypatch: pytest.MonkeyPatch, attempts: list[str]) -> None:
    def blocked(*args: object, **kwargs: object) -> None:
        attempts.append("socket")
        raise AssertionError("Connector attempted network I/O")

    # Patch methods on the original wrapper too, for sockets created before the
    # module-level factory is replaced. Native _socket.socket is immutable.
    for method in ("connect", "connect_ex", "sendto", "sendmsg"):
        if hasattr(socket.socket, method):
            monkeypatch.setattr(socket.socket, method, blocked)
    for module in (socket, _socket):
        for name in (
            "socket",
            "socketpair",
            "create_connection",
            "create_server",
            "fromfd",
            "fromshare",
            "getaddrinfo",
            "getnameinfo",
            "gethostbyname",
            "gethostbyname_ex",
            "gethostbyaddr",
        ):
            if hasattr(module, name):
                monkeypatch.setattr(module, name, blocked)
    for name in ("open_connection", "open_unix_connection", "start_server", "start_unix_server"):
        if hasattr(asyncio, name):
            monkeypatch.setattr(asyncio, name, blocked)
    classes = [asyncio.BaseEventLoop, asyncio.selector_events.BaseSelectorEventLoop]
    for name in ("SelectorEventLoop", "ProactorEventLoop"):
        cls = getattr(asyncio, name, None)
        if cls is not None and cls not in classes:
            classes.append(cls)
    for cls in classes:
        for name in (
            "create_connection",
            "create_datagram_endpoint",
            "create_server",
            "create_unix_connection",
            "create_unix_server",
            "sock_connect",
            "sock_sendto",
            "sock_sendall",
            "getaddrinfo",
            "getnameinfo",
        ):
            # Only patch definitions on this class: inherited replacements must
            # not be left behind after pytest restores the parent class.
            if name in cls.__dict__:
                monkeypatch.setattr(cls, name, blocked)
