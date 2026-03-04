import socket
from typing import List, Tuple

import pytest
from fastapi import HTTPException

from app.scanner.sanitization import (
    ALLOWED_PORTS,
    normalize_target,
    resolve_and_validate_host,
)


def _fake_getaddrinfo(ips: List[str]) -> List[Tuple[int, int, int, str, Tuple[str, int]]]:
    return [
        (
            socket.AF_INET6 if ":" in ip else socket.AF_INET,
            socket.SOCK_STREAM,
            6,
            "",
            (ip, 0),
        )
        for ip in ips
    ]


@pytest.mark.parametrize(
    "target",
    [
        "http://127.0.0.1",
        "https://127.0.0.1",
        "http://192.168.1.10",
        "https://192.168.1.10",
        "https://[::1]",
    ],
)
def test_normalize_blocks_ip_literals(target: str) -> None:
    with pytest.raises(HTTPException):
        normalize_target(target)


def test_normalize_blocks_disallowed_port() -> None:
    assert 8080 not in ALLOWED_PORTS
    with pytest.raises(HTTPException):
        normalize_target("https://example.com:8080")


def test_normalize_blocks_disallowed_scheme() -> None:
    with pytest.raises(HTTPException):
        normalize_target("file://example.com")


def test_normalize_blocks_credentials_in_url() -> None:
    with pytest.raises(HTTPException):
        normalize_target("http://user:pass@example.com")


def test_normalize_allows_public_domain() -> None:
    normalized = normalize_target("https://example.com")
    assert normalized["hostname"] == "example.com"
    assert normalized["registrable_domain"] == "example.com"


def test_resolve_and_validate_all_public_ips(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_getaddrinfo(host, port, type=socket.SOCK_STREAM):  # type: ignore[override]
        return _fake_getaddrinfo(["93.184.216.34"])

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)

    ips = resolve_and_validate_host("example.com")
    assert ips == ["93.184.216.34"]


def test_resolve_blocks_if_any_ip_private(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_getaddrinfo(host, port, type=socket.SOCK_STREAM):  # type: ignore[override]
        return _fake_getaddrinfo(["93.184.216.34", "10.0.0.1"])

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)

    with pytest.raises(HTTPException):
        resolve_and_validate_host("example.com")

