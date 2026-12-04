from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import quote

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

# --------------------------------------------------------------------------
# 설정
# --------------------------------------------------------------------------

MAX_FRAME_BYTES = 128 * 1024        # WebSocket 프레임 상한
MAX_PUBKEY_LEN = 512                # base64 공개키 길이 상한 (P-256 raw = 88자)
MAX_CERTIFICATE_LEN = 16 * 1024     # PEM 인증서 길이 상한
MAX_CIPHERTEXT_LEN = 64 * 1024      # base64 암호문 길이 상한
MAX_IV_LEN = 64                     # base64 IV 길이 상한 (12바이트 -> 16자)

REGISTER_TIMEOUT = 10
SEND_TIMEOUT = 5
MAX_CONNECTIONS = 200
MAX_CONNECTIONS_PER_IP = 10
MAX_CLIENTS = 200

active_connections = 0
ip_connections: dict[str, int] = {}
connection_lock = asyncio.Lock()

NICK_RE = re.compile(r"^[A-Za-z0-9_\-가-힣]{2,20}$") #닉네임 영어 혹은 숫자, 언더바(_), 한글 2자 이상 20자 이하
B64_RE = re.compile(r"^[A-Za-z0-9+/_\-]+={0,2}$")   # base64 / base64url 모두 허용
CERTIFICATE_ID_URI_PREFIX = "urn:e2ee-chat:user:" # 인증서 틀. 뒤에 user id가 붙음

# 암호화된 메시지 주고받을 때 필요 데이터 정리 항목을 정의
ENVELOPE_REQUIRED = {"ciphertext", "iv"} # 암호화 메시지, 초기화 벡터
ENVELOPE_OPTIONAL = {"seq"} # 메시지 순서 번호
ENVELOPE_ALLOWED = ENVELOPE_REQUIRED | ENVELOPE_OPTIONAL # 위 세 항목을 하나의 집합으로 정리

# 프로그램 로그 기록
logging.basicConfig( # 로그를 어떤 형식으로 출력할지 설정
    level=logging.INFO, # 출력 로그 수준
    format="%(asctime)s | %(levelname)-5s | %(message)s", # 로그 출력 형식
    datefmt="%H:%M:%S", # 시간은 시:분:초 형식
)
log = logging.getLogger("e2ee-relay")


# --------------------------------------------------------------------------
# 접속 관리
# --------------------------------------------------------------------------

@dataclass
class Client:
    ws: WebSocket
    cid: str
    pubkey: str # base64 (서버는 '전달'만 하고 쓰지 않는다)
    certificate: str # PEM (서버는 신뢰 체인을 검증하지 않고 전달만 한다)
    joined_at: float = field(default_factory=time.time)
    # 여러 코루틴이 같은 소켓에 동시에 send 하는 것을 막는다
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)


class Hub:
    """접속 중인 클라이언트 테이블. 메시지는 절대 보관하지 않는다."""

    def __init__(self) -> None:
        self._clients: dict[str, Client] = {}

    # --- 등록 / 해제 ---------------------------------------------------

    def add(self, client: Client) -> bool:
        if len(self._clients) >= MAX_CLIENTS:
            return False

        prospective_roster = self.roster() + [{
            "id": client.cid,
            "pubkey": client.pubkey,
            "certificate": client.certificate,
        }]
        roster_frame = json.dumps(
            {"type": "users", "users": prospective_roster},
            ensure_ascii=False,
        ).encode("utf-8")
        if len(roster_frame) > MAX_FRAME_BYTES:
            return False

        self._clients[client.cid] = client
        return True

    def remove(self, cid: str) -> None:
        self._clients.pop(cid, None)

    def get(self, cid: str) -> Client | None:
        return self._clients.get(cid)

    def exists(self, cid: str) -> bool:
        return cid in self._clients

    def roster(self, exclude: str | None = None) -> list[dict[str, str]]:
        return [
            {"id": c.cid, "pubkey": c.pubkey, "certificate": c.certificate}
            for c in self._clients.values()
            if c.cid != exclude
        ]

    # --- 전송 -----------------------------------------------------------

    async def send(self, cid: str, obj: dict[str, Any]) -> bool:
        client = self._clients.get(cid)
        if client is None:
            return False
        try:
            async with client.lock:
                await asyncio.wait_for(
                    client.ws.send_text(json.dumps(obj, ensure_ascii=False)),
                    timeout=SEND_TIMEOUT,
                )
            return True
        except Exception:
            return False

    async def broadcast(self, obj: dict[str, Any], exclude: str | None = None) -> None:
        targets = [c.cid for c in self._clients.values() if c.cid != exclude]
        await asyncio.gather(*(self.send(cid, obj) for cid in targets))


hub = Hub()

async def acquire_connection(ip: str) -> bool:
    global active_connections

    async with connection_lock:
        if active_connections >= MAX_CONNECTIONS:
            return False

        if ip_connections.get(ip, 0) >= MAX_CONNECTIONS_PER_IP:
            return False

        active_connections += 1
        ip_connections[ip] = ip_connections.get(ip, 0) + 1
        return True


async def release_connection(ip: str) -> None:
    global active_connections

    async with connection_lock:
        active_connections -= 1
        ip_connections[ip] -= 1

        if ip_connections[ip] == 0:
            del ip_connections[ip]


app = FastAPI(title="E2EE Chat Relay", version="1.0")


# --------------------------------------------------------------------------
# 검증 헬퍼
# --------------------------------------------------------------------------

class ProtocolError(Exception):
    """프로토콜 위반. 사유를 클라이언트에 돌려준다."""


def want_b64(value: Any, field_name: str, max_len: int) -> str:
    if not isinstance(value, str) or not value:
        raise ProtocolError(f"{field_name}: 문자열이어야 합니다")
    if len(value) > max_len:
        raise ProtocolError(f"{field_name}: 너무 깁니다 (>{max_len})")
    if not B64_RE.match(value):
        raise ProtocolError(f"{field_name}: base64 형식이 아닙니다")
    return value


def validate_certificate(value: Any, cid: str) -> str:
    if not isinstance(value, str) or not value:
        raise ProtocolError("certificate: PEM 문자열이어야 합니다")
    try:
        encoded = value.encode("ascii")
    except UnicodeEncodeError as e:
        raise ProtocolError("certificate: ASCII PEM 형식이어야 합니다") from e
    if len(encoded) > MAX_CERTIFICATE_LEN:
        raise ProtocolError(f"certificate: 너무 깁니다 (>{MAX_CERTIFICATE_LEN} bytes)")

    normalized = encoded.replace(b"\r\n", b"\n")
    try:
        certificate = x509.load_pem_x509_certificate(normalized)
    except ValueError as e:
        raise ProtocolError("certificate: 올바른 단일 PEM 인증서가 아닙니다") from e

    # 표준 단일 PEM으로 제한해 여러 인증서나 뒤에 붙은 데이터를 거부한다.
    if certificate.public_bytes(Encoding.PEM) != normalized:
        raise ProtocolError("certificate: 표준 단일 PEM 형식이어야 합니다")

    try:
        san = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound as e:
        raise ProtocolError("certificate: Subject Alternative Name이 필요합니다") from e

    identity_uris = [
        uri for uri in san.get_values_for_type(x509.UniformResourceIdentifier)
        if uri.startswith(CERTIFICATE_ID_URI_PREFIX)
    ]
    expected_uri = CERTIFICATE_ID_URI_PREFIX + quote(cid, safe="-_")
    if identity_uris != [expected_uri]:
        raise ProtocolError("certificate: SAN 사용자 ID가 등록 ID와 일치하지 않습니다")
    return normalized.decode("ascii")


def validate_envelope(payload: Any) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise ProtocolError("payload: 객체여야 합니다")

    keys = set(payload.keys())
    unknown = keys - ENVELOPE_ALLOWED
    if unknown:
        raise ProtocolError(
            f"허용되지 않은 필드: {sorted(unknown)} "
            f"(이 서버는 {sorted(ENVELOPE_ALLOWED)} 외에는 중계하지 않습니다)"
        )
    missing = ENVELOPE_REQUIRED - keys
    if missing:
        raise ProtocolError(f"필수 필드 누락: {sorted(missing)}")

    envelope: dict[str, Any] = {
        "ciphertext": want_b64(payload["ciphertext"], "ciphertext", MAX_CIPHERTEXT_LEN),
        "iv": want_b64(payload["iv"], "iv", MAX_IV_LEN),
    }
    if "seq" in payload:
        seq = payload["seq"]
        if not isinstance(seq, int) or seq < 0:
            raise ProtocolError("seq: 0 이상의 정수여야 합니다")
        envelope["seq"] = seq
    return envelope


def preview(b64: str, n: int = 32) -> str:
    """로그용 암호문 미리보기 (평문이 아님을 눈으로 확인시키는 용도)."""
    return b64[:n] + ("…" if len(b64) > n else "")


# --------------------------------------------------------------------------
# WebSocket 엔드포인트
# --------------------------------------------------------------------------
@app.websocket("/ws")
async def websocket_endpoint(ws: WebSocket) -> None:
    ip = ws.client.host if ws.client else "unknown"

    if not await acquire_connection(ip):
        await ws.close(code=1013, reason="connection limit exceeded")
        return

    client: Client | None = None

    try:
        await ws.accept()

        client = await handle_registration(ws)
        if client is None:
            return

        while True:
            raw = await ws.receive_text()

            if len(raw.encode("utf-8")) > MAX_FRAME_BYTES:
                await reject(ws, "frame too large")
                continue

            try:
                msg = json.loads(raw)

                if not isinstance(msg, dict):
                    raise ProtocolError("JSON 객체가 아닙니다")

                await dispatch(client, msg)

            except json.JSONDecodeError:
                await reject(ws, "JSON 파싱 실패")

            except ProtocolError as e:
                await reject(ws, str(e))

    except WebSocketDisconnect:
        pass

    except Exception as e:
        log.warning("unexpected error: %s", type(e).__name__)

    finally:
        if client is not None:
            hub.remove(client.cid)
            log.info(
                "LEAVE  id=%s  (online=%d)",
                client.cid,
                len(hub.roster())
            )

        await release_connection(ip)
        if client is not None:
            await hub.broadcast({"type": "peer_offline", "id": client.cid})


async def handle_registration(ws: WebSocket) -> Client | None:
    """최초 등록: 닉네임 + 공개키 + ID가 결합된 인증서를 받는다."""
    try:
        raw = await asyncio.wait_for(
            ws.receive_text(),
            timeout=REGISTER_TIMEOUT,
        )
    except asyncio.TimeoutError:
        await ws.close(code=4000, reason="register timeout")
        return None
    except WebSocketDisconnect:
        return None

    if len(raw.encode("utf-8")) > MAX_FRAME_BYTES:
        await ws.close(code=4005, reason="등록 프레임이 너무 큽니다")
        return None
    try:
        first = json.loads(raw)
    except json.JSONDecodeError:
        await ws.close(code=4000, reason="register 실패")
        return None

    if not isinstance(first, dict) or first.get("type") != "register":
        await ws.close(code=4000, reason="첫 메시지는 register 여야 합니다")
        return None

    cid = first.get("id")
    if not isinstance(cid, str) or not NICK_RE.match(cid):
        await ws.close(code=4001, reason="잘못된 ID 형식")
        return None
    if hub.exists(cid):
        await ws.close(code=4002, reason="이미 사용 중인 ID")
        return None

    try:
        pubkey = want_b64(first.get("pubkey"), "pubkey", MAX_PUBKEY_LEN)
    except ProtocolError as e:
        await ws.close(code=4003, reason=str(e))
        return None

    try:
        certificate = validate_certificate(first.get("certificate"), cid)
    except ProtocolError as e:
        await ws.close(code=4004, reason=str(e))
        return None

    client = Client(ws=ws, cid=cid, pubkey=pubkey, certificate=certificate)

    if not hub.add(client):
        await ws.close(code=1013, reason="server full")
        return None

    # 본인에게: 등록 완료 + 현재 접속자 명단(공개키 포함)
    await hub.send(cid, {
        "type": "registered",
        "id": cid,
        "users": hub.roster(exclude=cid),
    })
    # 나머지에게: 새 피어 등장 (공개키 배포 -> ECDH 준비)
    await hub.broadcast(
        {"type": "peer_online", "id": cid, "pubkey": pubkey, "certificate": certificate},
        exclude=cid,
    )

    log.info("JOIN   id=%s  pubkey=%s  certificate=present  (online=%d)",
             cid, preview(pubkey, 24), len(hub.roster()))
    return client


async def dispatch(client: Client, msg: dict[str, Any]) -> None:
    mtype = msg.get("type")

    if mtype == "relay":
        await handle_relay(client, msg)

    elif mtype == "list":
        await hub.send(client.cid, {"type": "users", "users": hub.roster(exclude=client.cid)})

    elif mtype == "get_pubkey":
        target = msg.get("target")
        peer = hub.get(target) if isinstance(target, str) else None
        if peer is None:
            raise ProtocolError(f"'{target}' 님은 접속 중이 아닙니다")
        await hub.send(client.cid, {
            "type": "pubkey",
            "id": peer.cid,
            "pubkey": peer.pubkey,
            "certificate": peer.certificate,
        })

    elif mtype == "ping":
        await hub.send(client.cid, {"type": "pong", "t": int(time.time() * 1000)})

    else:
        raise ProtocolError(f"알 수 없는 type: {mtype!r}")


async def handle_relay(client: Client, msg: dict[str, Any]) -> None:
    """암호문 중계 — 서버가 하는 일의 전부."""
    to = msg.get("to")
    if not isinstance(to, str) or not hub.exists(to):
        raise ProtocolError(f"'{to}' 님은 접속 중이 아닙니다")
    if to == client.cid:
        raise ProtocolError("자기 자신에게는 보낼 수 없습니다")

    envelope = validate_envelope(msg.get("payload"))

    delivered = await hub.send(to, {
        "type": "message",
        "from": client.cid,
        "payload": envelope,          # 받은 그대로, 손대지 않고 전달
        "ts": int(time.time() * 1000),
    })

    # 로그: 메타데이터 + 암호문 미리보기만. 평문은 애초에 서버에 도달하지 않는다.
    log.info(
        "RELAY  %s -> %s  bytes=%d  iv=%s  ct=%s",
        client.cid, to, len(envelope["ciphertext"]),
        envelope["iv"], preview(envelope["ciphertext"]),
    )

    await hub.send(client.cid, {
        "type": "ack",
        "to": to,
        "seq": envelope.get("seq"),
        "delivered": delivered,
    })


async def reject(ws: WebSocket, reason: str) -> None:
    log.warning("REJECT %s", reason)
    try:
        await ws.send_text(json.dumps({"type": "error", "reason": reason}, ensure_ascii=False))
    except Exception:
        pass


# --------------------------------------------------------------------------
# 부가 HTTP 엔드포인트
# --------------------------------------------------------------------------

@app.get("/health")
async def health() -> JSONResponse:
    return JSONResponse({"status": "ok", "online": len(hub.roster())})


@app.get("/users")
async def users() -> JSONResponse:
    """서버가 보관 중인 전부 = ID와 공개키. 평문도, 개인키도, 메시지도 없다."""
    return JSONResponse({"users": hub.roster()})


@app.get("/")
async def index():
    page = Path(__file__).with_name("test_client.html")
    if page.exists():
        return FileResponse(page)
    return JSONResponse({"service": "E2EE Chat Relay", "ws": "/ws"})


def tls_options_from_env() -> dict[str, str]:
    certfile = os.environ.get("E2EE_TLS_CERTFILE")
    keyfile = os.environ.get("E2EE_TLS_KEYFILE")
    if bool(certfile) != bool(keyfile):
        raise RuntimeError("E2EE_TLS_CERTFILE과 E2EE_TLS_KEYFILE을 함께 설정해야 합니다")
    if not certfile:
        return {}
    if not Path(certfile).is_file():
        raise FileNotFoundError(f"TLS 인증서 파일을 찾을 수 없습니다: {certfile}")
    if not Path(keyfile).is_file():
        raise FileNotFoundError(f"TLS 개인키 파일을 찾을 수 없습니다: {keyfile}")
    return {"ssl_certfile": certfile, "ssl_keyfile": keyfile}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000, **tls_options_from_env())
