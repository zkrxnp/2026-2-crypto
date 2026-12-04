from __future__ import annotations

import asyncio
import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from urllib.parse import quote

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID

import server


def make_certificate(cid: str, key=None) -> str:
    if key is None:
        key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cid)]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test CA")]))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName([
                x509.UniformResourceIdentifier(
                    server.CERTIFICATE_ID_URI_PREFIX + quote(cid, safe="-_")
                )
            ]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    return certificate.public_bytes(Encoding.PEM).decode("ascii")


class FakeWebSocket:
    def __init__(self, registration: dict[str, str]) -> None:
        self.registration = json.dumps(registration)
        self.sent: list[dict] = []
        self.closed: tuple[int, str] | None = None
        self.client = SimpleNamespace(host="192.0.2.10")
        self.accepted = False

    async def accept(self) -> None:
        self.accepted = True

    async def receive_text(self) -> str:
        return self.registration

    async def send_text(self, text: str) -> None:
        self.sent.append(json.loads(text))

    async def close(self, code: int, reason: str) -> None:
        self.closed = (code, reason)


class WaitingWebSocket(FakeWebSocket):
    async def receive_text(self) -> str:
        await asyncio.Event().wait()


class SlowWebSocket(FakeWebSocket):
    async def send_text(self, text: str) -> None:
        await asyncio.Event().wait()


def registration(cid: str, certificate: str) -> dict[str, str]:
    return {
        "type": "register",
        "id": cid,
        "pubkey": "AQ==",
        "certificate": certificate,
    }


def test_certificate_must_be_single_pem_with_matching_san_id():
    certificate = make_certificate("철수")
    assert server.validate_certificate(certificate, "철수") == certificate

    with pytest.raises(server.ProtocolError, match="등록 ID"):
        server.validate_certificate(certificate, "영희")

    with pytest.raises(server.ProtocolError, match="단일 PEM"):
        server.validate_certificate(certificate + certificate, "철수")


def test_certificate_size_is_limited():
    with pytest.raises(server.ProtocolError, match="너무 깁니다"):
        server.validate_certificate("x" * (server.MAX_CERTIFICATE_LEN + 1), "alice")


def test_registration_includes_certificates_in_peer_roster(monkeypatch):
    hub = server.Hub()
    monkeypatch.setattr(server, "hub", hub)
    alice_cert = make_certificate("alice")
    bob_cert = make_certificate("bob")
    alice = FakeWebSocket(registration("alice", alice_cert))
    bob = FakeWebSocket(registration("bob", bob_cert))

    async def register_both():
        assert await server.handle_registration(alice) is not None
        assert await server.handle_registration(bob) is not None

    asyncio.run(register_both())

    assert bob.sent[0]["users"] == [
        {"id": "alice", "pubkey": "AQ==", "certificate": alice_cert}
    ]
    assert alice.sent[-1] == {
        "type": "peer_online",
        "id": "bob",
        "pubkey": "AQ==",
        "certificate": bob_cert,
    }


def test_registration_rejects_certificate_for_different_id(monkeypatch):
    monkeypatch.setattr(server, "hub", server.Hub())
    ws = FakeWebSocket(registration("alice", make_certificate("mallory")))

    assert asyncio.run(server.handle_registration(ws)) is None
    assert ws.closed is not None and ws.closed[0] == 4004
    assert not server.hub.exists("alice")


def test_tls_options_require_both_files(monkeypatch, tmp_path):
    certfile = tmp_path / "server.pem"
    keyfile = tmp_path / "server.key"
    certfile.write_text("test cert")
    keyfile.write_text("test key")

    monkeypatch.setenv("E2EE_TLS_CERTFILE", str(certfile))
    monkeypatch.delenv("E2EE_TLS_KEYFILE", raising=False)
    with pytest.raises(RuntimeError, match="함께 설정"):
        server.tls_options_from_env()

    monkeypatch.setenv("E2EE_TLS_KEYFILE", str(keyfile))
    assert server.tls_options_from_env() == {
        "ssl_certfile": str(certfile),
        "ssl_keyfile": str(keyfile),
    }


def test_registration_times_out_without_consuming_a_client_slot(monkeypatch):
    monkeypatch.setattr(server, "REGISTER_TIMEOUT", 0.01)
    monkeypatch.setattr(server, "active_connections", 0)
    monkeypatch.setattr(server, "ip_connections", {})
    monkeypatch.setattr(server, "connection_lock", asyncio.Lock())
    ws = WaitingWebSocket({})

    asyncio.run(server.websocket_endpoint(ws))
    assert ws.closed is not None and ws.closed[0] == 4000
    assert ws.accepted
    assert server.active_connections == 0
    assert server.ip_connections == {}


def test_connection_limits_are_enforced_and_released(monkeypatch):
    monkeypatch.setattr(server, "MAX_CONNECTIONS", 2)
    monkeypatch.setattr(server, "MAX_CONNECTIONS_PER_IP", 1)
    monkeypatch.setattr(server, "active_connections", 0)
    monkeypatch.setattr(server, "ip_connections", {})
    monkeypatch.setattr(server, "connection_lock", asyncio.Lock())

    async def exercise_limits():
        assert await server.acquire_connection("192.0.2.1")
        assert not await server.acquire_connection("192.0.2.1")
        assert await server.acquire_connection("192.0.2.2")
        assert not await server.acquire_connection("192.0.2.3")

        await server.release_connection("192.0.2.1")
        assert await server.acquire_connection("192.0.2.2") is False
        await server.release_connection("192.0.2.2")
        assert server.active_connections == 0
        assert server.ip_connections == {}

    asyncio.run(exercise_limits())


def test_websocket_is_rejected_when_global_connection_limit_is_full(monkeypatch):
    monkeypatch.setattr(server, "MAX_CONNECTIONS", 1)
    monkeypatch.setattr(server, "MAX_CONNECTIONS_PER_IP", 10)
    monkeypatch.setattr(server, "active_connections", 1)
    monkeypatch.setattr(server, "ip_connections", {"192.0.2.1": 1})
    monkeypatch.setattr(server, "connection_lock", asyncio.Lock())
    ws = FakeWebSocket({})

    asyncio.run(server.websocket_endpoint(ws))

    assert ws.closed is not None and ws.closed[0] == 1013
    assert not ws.accepted
    assert server.active_connections == 1


def test_hub_rejects_registration_that_exceeds_roster_frame_limit(monkeypatch):
    monkeypatch.setattr(server, "MAX_FRAME_BYTES", 220)
    hub = server.Hub()
    ws = FakeWebSocket({})
    first = server.Client(ws=ws, cid="alice", pubkey="AQ==", certificate="x" * 90)
    second = server.Client(ws=ws, cid="bob", pubkey="AQ==", certificate="y" * 90)

    assert hub.add(first)
    assert not hub.add(second)
    assert len(hub.roster()) == 1


def test_slow_client_send_is_timed_out(monkeypatch):
    monkeypatch.setattr(server, "SEND_TIMEOUT", 0.01)
    hub = server.Hub()
    hub.add(server.Client(
        ws=SlowWebSocket({}),
        cid="alice",
        pubkey="AQ==",
        certificate="certificate",
    ))

    assert asyncio.run(hub.send("alice", {"type": "ping"})) is False
