from __future__ import annotations

import asyncio
import json
from datetime import datetime, timedelta, timezone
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

    async def receive_text(self) -> str:
        return self.registration

    async def send_text(self, text: str) -> None:
        self.sent.append(json.loads(text))

    async def close(self, code: int, reason: str) -> None:
        self.closed = (code, reason)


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
