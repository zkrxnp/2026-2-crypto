"""브라우저 E2E 테스트: 실제 server.py + 헤드리스 Chromium 창 여러 개.

client/index.html을 파일로 열어 접속하고, 브라우저가 실제로 주고받은 WebSocket 프레임과
서버 로그에서 평문이 보이지 않는지, 변조·재전송·재접속을 클라이언트가 올바르게 처리하는지 본다.

실행:
  pip install pytest playwright && playwright install chromium
  pytest tests/test_client_e2e.py
  (이미 설치된 Chromium을 쓰려면 CHROMIUM_PATH=/경로/chrome 지정)
"""

from __future__ import annotations

import base64
import json
import os
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from test_server import make_certificate
from tools.build_trust_list import trust_record

playwright_api = pytest.importorskip("playwright.sync_api")
expect = playwright_api.expect

ROOT = Path(__file__).resolve().parent.parent
CLIENT_URL = (ROOT / "client" / "index.html").as_uri()


# --------------------------------------------------------------------------
# 픽스처
# --------------------------------------------------------------------------

@pytest.fixture(scope="module")
def server(tmp_path_factory):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]

    log_path = tmp_path_factory.mktemp("server") / "server.log"
    log_file = open(log_path, "w", encoding="utf-8")
    proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "server:app", "--host", "127.0.0.1", "--port", str(port)],
        cwd=ROOT, stdout=log_file, stderr=subprocess.STDOUT,
        env={**os.environ, "PYTHONIOENCODING": "utf-8"},
    )
    deadline = time.time() + 15
    while True:
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=1)
            break
        except OSError:
            if time.time() > deadline or proc.poll() is not None:
                proc.kill()
                raise RuntimeError("서버가 뜨지 않았습니다: " + log_path.read_text(encoding="utf-8"))
            time.sleep(0.2)

    yield {"ws": f"ws://127.0.0.1:{port}/ws", "log": log_path}

    proc.terminate()
    proc.wait(timeout=10)
    log_file.close()


@pytest.fixture(scope="module")
def browser():
    with playwright_api.sync_playwright() as p:
        b = p.chromium.launch(executable_path=os.environ.get("CHROMIUM_PATH") or None)
        yield b
        b.close()


class Client:
    """브라우저 창 하나 = 사용자 한 명. 오간 WebSocket 프레임과 페이지 오류를 모은다."""

    def __init__(self, browser, server, nickname, expect_ok=True, certificate_id=None, identity=None):
        self.context = browser.new_context()
        self.page = self.context.new_page()
        self.frames: list[str] = []
        self.errors: list[str] = []
        self.page.on("websocket", self._watch)
        self.page.on("pageerror", lambda e: self.errors.append(str(e)))
        self.page.on("console", lambda m: m.type == "error" and self.errors.append(m.text))

        self.page.goto(CLIENT_URL)
        self.page.fill("#nickname", nickname)
        self.page.fill("#server-url", server["ws"])
        self.certificate = identity[0] if identity else make_certificate(certificate_id or nickname)
        self.page.set_input_files("#certificate", {
            "name": "user.pem", "mimeType": "application/x-pem-file",
            "buffer": self.certificate.encode("ascii"),
        })
        if identity:
            _, private_key, records = identity
            self.page.select_option("#auth-mode", "certificate")
            self.page.set_input_files("#signing-key", {
                "name": "key.pem", "mimeType": "application/x-pem-file", "buffer": private_key,
            })
            self.page.set_input_files("#trust-list", {
                "name": "trust.json", "mimeType": "application/json",
                "buffer": json.dumps({"version": 1, "certificates": records}).encode("utf-8"),
            })
        self.page.click("#login-button")
        if expect_ok:
            expect(self.page.locator("#chat-view")).to_be_visible()

    def _watch(self, ws):
        self.ws = ws
        ws.on("framesent", lambda payload: self.frames.append(str(payload)))
        ws.on("framereceived", lambda payload: self.frames.append(str(payload)))

    def open_chat(self, peer):
        self.page.click(f'.peer[data-peer="{peer}"]')
        expect(self.page.locator("#safety-number")).to_be_visible()

    def confirm_safety_number(self, number):
        self.page.fill("#peer-safety-number", number)
        self.page.click("#verify-safety-button")

    def verify_peer(self, peer):
        self.confirm_safety_number(peer.page.locator("#safety-number").inner_text())
        expect(self.page.locator("#conv-state")).to_have_text("종단간 암호화 · 안전 번호 확인됨")

    def open_tools(self):
        self.page.locator("#tools").evaluate("d => { d.open = true; }")

    def send(self, text, tamper=None):
        if tamper:
            self.open_tools()
            self.page.select_option("#tamper-mode", tamper)
        self.page.fill("#message-input", text)
        self.page.press("#message-input", "Enter")

    def received(self):
        return self.page.locator(".entry.in .text")

    def close(self):
        self.context.close()


# --------------------------------------------------------------------------
# 테스트
# --------------------------------------------------------------------------

def test_chat_roundtrip_without_plaintext_on_wire_or_in_log(server, browser):
    secret1 = "비밀메시지-PLAINTEXT-7f3a"
    secret2 = "답장도-비밀-PLAINTEXT-91c0"
    alice = Client(browser, server, "alice")
    bob = Client(browser, server, "bob")

    alice.open_chat("bob")
    bob.open_chat("alice")
    alice.verify_peer(bob)
    bob.verify_peer(alice)
    alice.send(secret1)
    expect(alice.page.locator(".entry.out .meta").last).to_contain_text("서버 중계 완료")
    expect(bob.received()).to_have_text([secret1])

    bob.send(secret2)
    expect(alice.received()).to_have_text([secret2])

    # 양쪽 안전 번호가 같다
    expect(alice.page.locator("#safety-number")).to_have_text(bob.page.locator("#safety-number").inner_text())

    # 브라우저가 실제로 주고받은 프레임: 닉네임(평문 메타데이터)은 보이지만 메시지는 안 보인다
    wire = "\n".join(alice.frames + bob.frames)
    assert '"relay"' in wire and '"ciphertext"' in wire
    assert "alice" in wire
    assert secret1 not in wire and secret2 not in wire
    register = next(frame for frame in map(json.loads, alice.frames) if frame["type"] == "register")
    assert register["certificate"] == alice.certificate
    assert set(register) == {"type", "id", "pubkey", "certificate"}

    # 단순 base64 인코딩 같은 가짜 암호화도 걸러내도록 암호문 필드를 풀어서도 확인한다
    ciphertexts = [
        base64.b64decode(frame["payload"]["ciphertext"])
        for frame in map(json.loads, alice.frames + bob.frames)
        if frame.get("type") in ("relay", "message")
    ]
    assert len(ciphertexts) == 4  # 두 메시지 x (보낸 쪽 relay + 받은 쪽 message)
    for ct in ciphertexts:
        assert secret1.encode() not in ct and secret2.encode() not in ct

    # 서버 로그에도 중계 기록은 있지만 평문은 없다
    log = server["log"].read_text(encoding="utf-8")
    assert "RELAY  alice -> bob" in log
    assert secret1 not in log and secret2 not in log

    assert alice.errors == [] and bob.errors == []
    alice.close()
    bob.close()


def test_safety_number_gates_outgoing_and_incoming_messages(server, browser):
    alice = Client(browser, server, "verify_a")
    bob = Client(browser, server, "verify_b")
    alice.open_chat("verify_b")
    bob.open_chat("verify_a")

    number = bob.page.locator("#safety-number").inner_text()
    wrong_number = ("1" if number[0] == "0" else "0") + number[1:]
    alice.confirm_safety_number(wrong_number)
    expect(alice.page.locator("#safety-error")).to_contain_text("일치하지 않습니다")
    expect(alice.page.locator("#message-input")).to_be_disabled()
    expect(alice.page.locator("#send-button")).to_be_disabled()
    alice.page.locator("#message-input").evaluate("input => { input.value = 'blocked'; }")
    alice.page.locator("#send-form").dispatch_event("submit")
    expect(alice.page.locator(".entry.out")).to_have_count(0)
    assert all(json.loads(frame).get("type") != "relay" for frame in alice.frames)

    bob.verify_peer(alice)
    with alice.ws.expect_event("framereceived", lambda frame: json.loads(frame).get("type") == "message"):
        bob.send("확인 전 메시지")
    expect(alice.received()).to_have_count(0)

    alice.confirm_safety_number(number.replace(" ", ""))
    expect(alice.page.locator("#message-input")).to_be_enabled()
    bob.send("확인 후 메시지")
    expect(alice.received()).to_have_text(["확인 후 메시지"])

    alice.close()
    bob.close()


@pytest.mark.parametrize("mode", ["ciphertext", "tag", "iv", "seq"])
def test_tampered_message_is_discarded(server, browser, mode):
    a = Client(browser, server, f"ta_{mode}")
    b = Client(browser, server, f"tb_{mode}")
    a.open_chat(f"tb_{mode}")
    b.open_chat(f"ta_{mode}")
    a.verify_peer(b)
    b.verify_peer(a)

    a.send("변조될 메시지", tamper=mode)
    expect(b.page.locator(".entry.system.error")).to_contain_text("폐기했습니다")
    expect(b.received()).to_have_count(0)
    # 변조 모드는 한 번만 적용되고, 다음 정상 메시지는 그대로 도착한다
    expect(a.page.locator("#tamper-mode")).to_have_value("none")
    a.send("정상 메시지")
    expect(b.received()).to_have_text(["정상 메시지"])

    assert a.errors == [] and b.errors == []
    a.close()
    b.close()


def test_replayed_message_is_discarded(server, browser):
    a = Client(browser, server, "replay_a")
    b = Client(browser, server, "replay_b")
    a.open_chat("replay_b")
    b.open_chat("replay_a")
    a.verify_peer(b)
    b.verify_peer(a)

    a.send("한 번만 보여야 함")
    expect(b.received()).to_have_text(["한 번만 보여야 함"])
    a.open_tools()
    a.page.click("#replay-button")
    expect(b.page.locator(".entry.system.warn")).to_contain_text("재전송된 메시지를 감지")
    expect(b.received()).to_have_count(1)
    a.close()
    b.close()


def test_peer_leaves_and_rejoins_with_new_keys(server, browser):
    a = Client(browser, server, "stay")
    b = Client(browser, server, "leaver")
    a.open_chat("leaver")
    b.open_chat("stay")
    a.verify_peer(b)
    b.verify_peer(a)
    a.send("첫 세션")
    expect(b.received()).to_have_text(["첫 세션"])
    old_safety = a.page.locator("#safety-number").inner_text()

    b.close()
    expect(a.page.locator(".entry.system").last).to_contain_text("나갔습니다")
    expect(a.page.locator("#conv-state")).to_have_text("오프라인")
    expect(a.page.locator("#message-input")).to_be_disabled()

    b2 = Client(browser, server, "leaver")
    expect(a.page.locator(".entry.system.warn").last).to_contain_text("새 키로 대화")
    expect(a.page.locator("#conv-state")).to_have_text("안전 번호 확인 필요")
    expect(a.page.locator("#message-input")).to_be_disabled()
    assert a.page.locator("#safety-number").inner_text() != old_safety

    b2.open_chat("stay")
    a.verify_peer(b2)
    b2.verify_peer(a)
    a.send("두 번째 세션")
    expect(b2.received()).to_have_text(["두 번째 세션"])
    expect(b2.page.locator("#safety-number")).to_have_text(a.page.locator("#safety-number").inner_text())
    a.close()
    b2.close()


def test_login_errors(server, browser):
    first = Client(browser, server, "dupe")
    second = Client(browser, server, "dupe", expect_ok=False)
    expect(second.page.locator("#login-error")).to_contain_text("이미 사용 중")

    second.page.fill("#nickname", "a")
    second.page.click("#login-button")
    expect(second.page.locator("#login-error")).to_contain_text("2~20자")
    first.close()
    second.close()


def test_certificate_must_match_registration_id(server, browser):
    client = Client(browser, server, "cert_user", expect_ok=False, certificate_id="another_user")
    expect(client.page.locator("#login-error")).to_contain_text("SAN 사용자 ID")
    expect(client.page.locator("#chat-view")).to_be_hidden()
    client.close()


def test_private_key_file_is_rejected_locally(server, browser):
    page = browser.new_page()
    sockets = []
    page.on("websocket", lambda ws: sockets.append(ws))
    page.goto(CLIENT_URL)
    page.fill("#nickname", "cert_user")
    page.fill("#server-url", server["ws"])
    page.set_input_files("#certificate", {
        "name": "wrong.pem", "mimeType": "application/x-pem-file",
        "buffer": b"-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----\n",
    })
    page.click("#login-button")
    expect(page.locator("#login-error")).to_contain_text("공개 인증서")
    assert sockets == []
    page.close()


def make_signing_identity(nickname):
    key = ec.generate_private_key(ec.SECP256R1())
    cert = make_certificate(nickname, key)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    return cert, pem, trust_record(nickname, cert)


def test_certificate_mode_checks_both_signatures_before_chat(server, browser):
    cert_a, key_a, record_a = make_signing_identity("signed_a")
    cert_b, key_b, record_b = make_signing_identity("signed_b")
    records = [record_a, record_b]
    a = Client(browser, server, "signed_a", identity=(cert_a, key_a, records))
    b = Client(browser, server, "signed_b", identity=(cert_b, key_b, records))
    a.page.click('.peer[data-peer="signed_b"]')
    confirmed = "종단간 암호화 · 인증서 확인됨"
    expect(a.page.locator("#conv-state")).to_have_text(confirmed)
    b.page.click('.peer[data-peer="signed_a"]')
    expect(b.page.locator("#conv-state")).to_have_text(confirmed)
    expect(a.page.locator("#safety-form")).to_be_hidden()
    expect(b.received()).to_have_count(0)
    a.send("인증서 확인 후 채팅")
    expect(b.received()).to_have_text(["인증서 확인 후 채팅"])
    relays = [frame["payload"]["seq"] for frame in map(json.loads, a.frames) if frame["type"] == "relay"]
    assert relays == [0, 1, 2]
    assert all("PRIVATE KEY" not in frame for frame in a.frames + b.frames)
    assert a.errors == [] and b.errors == []
    b.close()
    expect(a.page.locator("#conv-state")).to_have_text("오프라인")
    expect(a.page.locator("#send-button")).to_be_disabled()
    b = Client(browser, server, "signed_b", identity=(cert_b, key_b, records))
    expect(a.page.locator("#conv-state")).to_have_text(confirmed)
    b.page.click('.peer[data-peer="signed_a"]')
    expect(b.page.locator("#conv-state")).to_have_text(confirmed)
    b.send("재접속 뒤 재인증")
    expect(a.received()).to_have_text(["재접속 뒤 재인증"])
    a.close()
    b.close()


def test_certificate_mode_never_falls_back_for_untrusted_peer(server, browser):
    cert_a, key_a, record_a = make_signing_identity("unknown_a")
    a = Client(browser, server, "unknown_a", identity=(cert_a, key_a, [record_a]))
    b = Client(browser, server, "unknown_b")
    a.page.click('.peer[data-peer="unknown_b"]')
    expect(a.page.locator("#conv-state")).to_contain_text("신뢰 목록에 없습니다")
    expect(a.page.locator("#send-button")).to_be_disabled()
    expect(a.page.locator("#safety-form")).to_be_hidden()
    a.close()
    b.close()


def test_history_is_opt_in_encrypted_and_can_be_deleted(server, browser):
    a = Client(browser, server, "archive_a")
    b = Client(browser, server, "archive_b")
    a.open_chat("archive_b")
    b.open_chat("archive_a")
    a.verify_peer(b)
    b.verify_peer(a)
    message = "저장 내용 <b>HTML 아님</b> E2EE-history-7fc3"
    password = "archive-only passphrase 42"
    b.send(message)
    expect(a.received()).to_have_text([message])
    assert a.page.evaluate("localStorage.length") == 0

    a.page.click("#save-history-button")
    a.page.fill("#history-password", password)
    a.page.fill("#history-confirm", password)
    a.page.click("#history-submit")
    expect(a.page.locator("#history-status")).to_contain_text("암호화해 저장했습니다")
    stored = a.page.evaluate("Object.entries(localStorage)")
    assert len(stored) == 1
    data = json.dumps(stored, ensure_ascii=False)
    assert all(value not in data for value in (message, "archive_a", "archive_b", password))
    assert all(password not in frame for frame in a.frames)

    a.page.reload()
    a.page.click("#login-history-button")
    expect(a.page.locator("#history-record option")).to_have_count(1)
    a.page.fill("#history-password", "incorrect passphrase 84")
    a.page.click("#history-submit")
    expect(a.page.locator("#history-status")).to_contain_text("열 수 없습니다")
    expect(a.page.locator("#history-preview")).to_be_empty()

    a.page.fill("#history-password", password)
    a.page.click("#history-submit")
    expect(a.page.locator("#history-preview")).to_contain_text(message)
    assert a.page.locator("#history-preview b").count() == 0

    a.page.once("dialog", lambda dialog: dialog.accept())
    a.page.click("#history-delete")
    expect(a.page.locator("#history-preview")).to_be_empty()
    a.page.reload()
    a.page.click("#login-history-button")
    expect(a.page.locator("#history-record option")).to_have_count(0)
    assert a.page.evaluate("localStorage.length") == 0
    a.close()
    b.close()


def test_message_text_is_not_interpreted_as_html(server, browser):
    a = Client(browser, server, "xss_a")
    b = Client(browser, server, "xss_b")
    a.open_chat("xss_b")
    b.open_chat("xss_a")
    a.verify_peer(b)
    b.verify_peer(a)

    payload = '<img src=x onerror="document.title=\'pwned\'"><b>bold</b>'
    a.send(payload)
    expect(b.received()).to_have_text([payload])
    assert b.page.locator("#messages img, #messages b").count() == 0
    assert b.page.title() != "pwned"
    a.close()
    b.close()
