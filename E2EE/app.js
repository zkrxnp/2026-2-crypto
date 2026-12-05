/*
 * 클라이언트 UI / 상태 관리
 *
 * crypto.js(E2EECrypto)와 relay.js(RelayClient)를 이어 붙여 화면을 그린다.
 *  - 암호 연산은 전부 E2EECrypto에 맡기고, 여기서는 키를 직접 다루지 않는다.
 *  - 화면에 넣는 문자열은 전부 textContent로 넣는다 (상대가 보낸 값을 HTML로 해석하지 않음).
 *  - 상대별로 송신/수신 작업을 각각 한 줄로 세워(Promise 체인) seq 순서가 뒤섞이지 않게 한다.
 */
(function () {
  'use strict';

  const C = window.E2EECrypto;
  const A = window.PeerAuth;
  const H = window.ChatHistory;
  const NICK_RE = /^[A-Za-z0-9_\-가-힣]{2,20}$/; // server.py NICK_RE와 같음
  const HISTORY_PREFIX = 'e2ee-chat/history/v1/';
  const HISTORY_ID_RE = /^\d{13}-[a-f0-9-]{36}$/;

  const TAMPER_LABELS = {
    ciphertext: '암호문 변조',
    tag: '인증 태그 변조',
    iv: 'IV 변조',
    seq: 'seq(AAD) 변조',
  };

  const STATUS_LABELS = {
    sending: '전송 중',
    delivered: '서버 중계 완료',
    undelivered: '상대에게 전달되지 않음',
    failed: '전송 실패',
  };

  const $ = (id) => document.getElementById(id);
  const el = {
    loginView: $('login-view'),
    loginForm: $('login-form'),
    nickname: $('nickname'),
    serverUrl: $('server-url'),
    certificate: $('certificate'),
    authMode: $('auth-mode'),
    identityFiles: $('identity-files'),
    signingKey: $('signing-key'),
    trustList: $('trust-list'),
    loginButton: $('login-button'),
    loginError: $('login-error'),
    chatView: $('chat-view'),
    meName: $('me-name'),
    connDot: $('conn-dot'),
    connText: $('conn-text'),
    peerList: $('peer-list'),
    peerEmpty: $('peer-empty'),
    tamperMode: $('tamper-mode'),
    replayButton: $('replay-button'),
    myPubkey: $('my-pubkey'),
    logoutButton: $('logout-button'),
    banner: $('banner'),
    convHeader: $('conv-header'),
    convName: $('conv-name'),
    convState: $('conv-state'),
    safety: $('safety'),
    safetyNumber: $('safety-number'),
    safetyForm: $('safety-form'),
    peerSafetyNumber: $('peer-safety-number'),
    safetyError: $('safety-error'),
    placeholder: $('placeholder'),
    messages: $('messages'),
    sendForm: $('send-form'),
    messageInput: $('message-input'),
    sendButton: $('send-button'),
    saveHistory: $('save-history-button'),
    loginHistory: $('login-history-button'),
    chatHistory: $('chat-history-button'),
    historyDialog: $('history-dialog'),
    historyTitle: $('history-title'),
    historyClose: $('history-close'),
    historyForm: $('history-form'),
    historySaveHelp: $('history-save-help'),
    historyChoose: $('history-choose'),
    historyRecord: $('history-record'),
    historyPassword: $('history-password'),
    historyConfirmField: $('history-confirm-field'),
    historyConfirm: $('history-confirm'),
    historySubmit: $('history-submit'),
    historyDelete: $('history-delete'),
    historyStatus: $('history-status'),
    historyPreview: $('history-preview'),
  };

  /** 접속 중일 때만 값이 있다. 나가거나 끊기면 키와 함께 통째로 버린다. */
  let state = null;
  let historyView = null;

  function newState() {
    return { relay: null, me: null, peers: new Map(), activeId: null, connected: false, sequences: new Map() };
  }

  function newPeer(id, pubB64, certificate) {
    return {
      id,
      pubB64,
      certificate,
      auth: null,
      authError: null,
      online: true,
      epoch: 0,              // 상대 공개키가 바뀔 때마다 증가
      sessionPromise: null,
      session: null,
      keyError: null,
      outbox: Promise.resolve(),
      inbox: Promise.resolve(),
      verifiedSequences: null,
      lastSent: null,        // 재전송 시연용
      entries: [],
      unread: 0,
    };
  }

  /** 상대가 나가거나 새 키로 들어오면 그 상대와의 세션 키와 확인 상태를 버린다. */
  function resetSession(peer) {
    peer.epoch += 1;
    peer.sessionPromise = null;
    peer.auth = null;
    peer.authError = null;
    peer.session = null;
    peer.keyError = null;
    peer.verifiedSequences = null;
    peer.lastSent = null;
  }

  function activePeer() {
    return state && state.activeId ? state.peers.get(state.activeId) || null : null;
  }

  function canChat(peer, epoch = peer?.epoch) {
    return !!(state?.connected && peer?.online && peer.verifiedSequences
      && state.peers.get(peer.id) === peer && peer.epoch === epoch
      && (!state.me.identity || (
        A.isCurrent(state.me.identity.record) && A.isCurrent(state.me.identity.records.get(peer.id))
      )));
  }

  function verifySafetyNumber(ev) {
    ev.preventDefault();
    const peer = activePeer();
    if (!state?.connected || state.me.identity || !peer?.online || !peer.session || peer.verifiedSequences) return;

    const entered = el.peerSafetyNumber.value.replace(/[\s-]/g, '');
    if (entered !== peer.session.safetyNumber.replaceAll(' ', '')) {
      el.safetyError.textContent = '안전 번호가 일치하지 않습니다. 신뢰하는 채널에서 상대 번호를 다시 확인하세요.';
      return;
    }

    enableChat(peer, 0);
    el.messageInput.focus();
  }

  function enableChat(peer, firstSeq) {
    // 같은 키가 다시 등록돼도 이전 메시지의 재전송을 막기 위해 순번은 유지한다.
    const publicKey = C.b64encode(C.b64decode(peer.pubB64));
    const key = `${peer.id}|${publicKey}`;
    if (!state.sequences.has(key)) state.sequences.set(key, { sendSeq: firstSeq, lastRecvSeq: firstSeq - 1 });
    peer.verifiedSequences = state.sequences.get(key);
    refreshHeader(peer);
  }

  function preparePeer(peer) {
    const task = state.me.identity ? startAuthentication(peer) : getSession(peer);
    task.catch(() => {});
  }

  function authIsCurrent(connection, peer, epoch) {
    return state === connection && connection.connected && peer.online
      && connection.peers.get(peer.id) === peer && peer.epoch === epoch;
  }

  function startAuthentication(peer) {
    if (peer.auth) return peer.auth;
    const connection = state;
    const epoch = peer.epoch;
    const { me, relay } = connection;
    const identity = me.identity;
    const current = () => authIsCurrent(connection, peer, epoch);
    peer.auth = (async () => {
      const { record, verifyKey } = await A.trustedCertificate(identity.records, peer.id, peer.certificate);
      if (!current()) return null;
      const session = await getSession(peer);
      if (!current()) return null;
      const local = { id: me.id, publicKey: me.publicB64, fingerprint: identity.record.fingerprint, nonce: A.challenge() };
      const remote = {
        id: peer.id,
        publicKey: C.b64encode(C.b64decode(peer.pubB64)),
        fingerprint: record.fingerprint,
        nonce: null,
      };
      const send = async (seq, text) => {
        const payload = await C.encryptMessage(session, seq, text, 0, 'peer-auth');
        if (!current()) return false;
        return (await relay.relay(peer.id, payload)).delivered;
      };
      if (!await send(A.HELLO_SEQ, local.nonce)) {
        throw new Error('상대에게 인증 요청을 보낼 수 없습니다.');
      }
      return { session, local, remote, record, verifyKey, send, sentProof: false };
    })().catch((error) => {
      if (current()) {
        peer.authError = error.message;
        refreshHeader(peer);
      }
      return null;
    });
    return peer.auth;
  }

  async function receiveAuthentication(connection, peer, epoch, payload) {
    const current = () => authIsCurrent(connection, peer, epoch);
    if (!current() || peer.verifiedSequences || typeof payload.ciphertext !== 'string' || payload.ciphertext.length > 512) return;
    try {
      const auth = await startAuthentication(peer);
      if (!auth || !current()) return;
      const { text } = await C.decryptMessage(auth.session, payload, 'peer-auth');
      if (!current()) return;
      if (payload.seq === A.HELLO_SEQ) {
        if (auth.remote.nonce || !A.validChallenge(text)) return;
        auth.remote.nonce = text;
        const proof = await A.sign(connection.me.identity.privateKey, auth.local, auth.remote);
        auth.sentProof = await auth.send(A.PROOF_SEQ, proof);
        if (!auth.sentProof) throw new Error('상대에게 서명을 보낼 수 없습니다.');
        return;
      }
      if (!auth.sentProof || !auth.remote.nonce || !A.isCurrent(auth.record)
          || !A.isCurrent(connection.me.identity.record)
          || !await A.verify(auth.verifyKey, text, auth.remote, auth.local)) {
        throw new Error('상대의 임시 키 서명을 확인할 수 없습니다.');
      }
      if (current()) {
        peer.authError = null;
        enableChat(peer, A.PROOF_SEQ + 1);
      }
    } catch {
      if (current()) {
        peer.authError = '상대의 임시 키 서명을 확인할 수 없습니다.';
        refreshHeader(peer);
      }
    }
  }

  // ------------------------------------------------------------------------
  // 세션 키
  // ------------------------------------------------------------------------

  function getSession(peer) {
    if (!peer.sessionPromise) {
      const me = state.me;
      const epoch = peer.epoch;
      peer.sessionPromise = (async () => C.deriveSession({
        myId: me.id,
        myPrivateKey: me.keyPair.privateKey,
        myPublicRaw: me.publicRaw,
        peerId: peer.id,
        peerPublicRaw: C.b64decode(peer.pubB64),
      }))().then(
        (session) => {
          if (peer.epoch === epoch) peer.session = session;
          refreshHeader(peer);
          return session;
        },
        (err) => {
          if (peer.epoch === epoch) peer.keyError = err.message;
          refreshHeader(peer);
          throw err;
        },
      );
    }
    return peer.sessionPromise;
  }

  // ------------------------------------------------------------------------
  // 보내기
  // ------------------------------------------------------------------------

  function flipBit(b64, pickIndex) {
    const bytes = C.b64decode(b64);
    bytes[pickIndex(bytes.length)] ^= 0x01;
    return C.b64encode(bytes);
  }

  /** 검증 도구: 암호화가 끝난 봉투를 보내기 직전에 한 군데 바꾼다. */
  function tamperPayload(payload, mode) {
    const out = { ...payload };
    if (mode === 'ciphertext') out.ciphertext = flipBit(payload.ciphertext, () => 0);
    if (mode === 'tag') out.ciphertext = flipBit(payload.ciphertext, (n) => n - 1); // 태그는 마지막 16바이트
    if (mode === 'iv') out.iv = flipBit(payload.iv, () => 0);
    if (mode === 'seq') out.seq = payload.seq + 1;
    return out;
  }

  function sendCurrent() {
    const peer = activePeer();
    if (!canChat(peer)) return;
    const text = el.messageInput.value;
    if (!text.trim()) return;
    if (text.length > C.MAX_TEXT_LENGTH) {
      showBanner(`메시지는 ${C.MAX_TEXT_LENGTH}자까지 보낼 수 있습니다.`, 'warn');
      return;
    }
    el.messageInput.value = '';

    const tamper = el.tamperMode.value === 'none' ? null : el.tamperMode.value;
    el.tamperMode.value = 'none';

    const entry = { kind: 'out', text, time: Date.now(), status: 'sending', tamper };
    addEntry(peer, entry);
    const relay = state.relay;
    const epoch = peer.epoch;
    peer.outbox = peer.outbox.then(() => deliver(relay, peer, epoch, entry));
  }

  async function deliver(relay, peer, epoch, entry) {
    try {
      if (!canChat(peer, epoch)) throw new Error('상대 확인 상태가 바뀌어 보내지 못했습니다');
      const seq = peer.verifiedSequences.sendSeq++;
      const payload = await C.encryptMessage(peer.session, seq, entry.text, entry.time);
      if (!canChat(peer, epoch)) throw new Error('상대 확인 상태가 바뀌어 보내지 못했습니다');
      const wirePayload = entry.tamper ? tamperPayload(payload, entry.tamper) : payload;
      if (!entry.tamper) peer.lastSent = wirePayload;
      entry.wire = { type: 'relay', to: peer.id, payload: wirePayload };
      updateEntry(entry);

      const ack = await relay.relay(peer.id, wirePayload);
      entry.status = ack.delivered ? 'delivered' : 'undelivered';
    } catch (err) {
      entry.status = 'failed';
      entry.note = err.message;
    }
    updateEntry(entry);
    updateComposer();
  }

  /** 검증 도구: 이미 보낸 정상 봉투를 한 번 더 보낸다. 수신 측은 seq로 걸러야 한다. */
  function replayLast() {
    const peer = activePeer();
    if (!canChat(peer) || !peer.lastSent) return;
    const payload = peer.lastSent;
    const epoch = peer.epoch;
    const entry = {
      kind: 'system',
      level: 'warn',
      text: `마지막 메시지(seq ${payload.seq}) 재전송을 요청했습니다.`,
      wire: { type: 'relay', to: peer.id, payload },
    };
    addEntry(peer, entry);
    const relay = state.relay;
    peer.outbox = peer.outbox.then(async () => {
      try {
        if (!canChat(peer, epoch)) throw new Error('상대 확인 상태가 바뀌었습니다');
        await relay.relay(peer.id, payload);
      } catch (err) {
        entry.text += ` (전송 실패: ${err.message})`;
        updateEntry(entry);
      }
    });
  }

  // ------------------------------------------------------------------------
  // 받기
  // ------------------------------------------------------------------------

  function onMessage(frame) {
    const connection = state;
    const peer = state.peers.get(frame.from);
    if (!peer?.online) return;
    const epoch = peer.epoch;
    if (connection.me.identity && (frame.payload.seq === A.HELLO_SEQ || frame.payload.seq === A.PROOF_SEQ)) {
      peer.inbox = peer.inbox.then(() => receiveAuthentication(connection, peer, epoch, frame.payload));
      return;
    }
    if (!connection.me.identity && !canChat(peer)) return;
    peer.inbox = peer.inbox.then(() => receive(peer, epoch, frame));
  }

  async function receive(peer, epoch, frame) {
    if (!canChat(peer, epoch)) return;
    let msg;
    try {
      msg = await C.decryptMessage(peer.session, frame.payload);
    } catch (err) {
      if (!canChat(peer, epoch)) return;
      // 인증 전에는 아무것도 표시하지 않는다
      addEntry(peer, {
        kind: 'system',
        level: 'error',
        text: `${peer.id}님이 보낸 메시지 1건을 폐기했습니다. ${err.message}`,
        wire: frame,
      });
      return;
    }
    if (!canChat(peer, epoch)) return;

    // 인증에 성공한 seq만 기준값을 올린다. 그래야 seq를 위조해도 기준값을 밀어낼 수 없다.
    const sequences = peer.verifiedSequences;
    if (frame.payload.seq <= sequences.lastRecvSeq) {
      addEntry(peer, {
        kind: 'system',
        level: 'warn',
        text: `재전송된 메시지를 감지해 폐기했습니다 (seq ${frame.payload.seq}, 마지막으로 받은 seq ${sequences.lastRecvSeq}).`,
        wire: frame,
      });
      return;
    }
    sequences.lastRecvSeq = frame.payload.seq;
    addEntry(peer, { kind: 'in', text: msg.text, time: msg.sent_at, wire: frame });
  }

  // ------------------------------------------------------------------------
  // 접속자 변화
  // ------------------------------------------------------------------------

  function onPeerOnline({ id, pubkey, certificate }) {
    // ID는 HKDF info와 AAD에 '|' 구분자로 들어가므로 서버 규칙에 맞는 ID만 받는다
    if (id === state.me.id || !NICK_RE.test(id)) return;
    let peer = state.peers.get(id);
    if (!peer) {
      peer = newPeer(id, pubkey, certificate);
      state.peers.set(id, peer);
    } else {
      const keyChanged = peer.pubB64 !== pubkey;
      resetSession(peer);
      peer.pubB64 = pubkey;
      peer.certificate = certificate;
      peer.online = true;
      addEntry(peer, {
        kind: 'system',
        level: keyChanged ? 'warn' : 'info',
        text: keyChanged
          ? `${id}님이 다시 접속했습니다. 새 키로 대화하려면 상대를 다시 확인해야 합니다.`
          : `${id}님이 다시 접속했습니다.`,
      });
    }
    renderPeers();
    if (peer.id === state.activeId) {
      refreshHeader(peer);
      preparePeer(peer);
    }
  }

  function onPeerOffline({ id }) {
    const peer = state.peers.get(id);
    if (!peer) return;
    peer.online = false;
    resetSession(peer);

    // 주고받은 메시지가 없고 보고 있는 대화도 아니면 목록에서 뺀다
    if (id !== state.activeId && !peer.entries.some((e) => e.kind !== 'system')) {
      state.peers.delete(id);
    } else {
      addEntry(peer, { kind: 'system', level: 'info', text: `${id}님이 나갔습니다. 이 대화의 세션 키를 폐기했습니다.` });
    }
    renderPeers();
    refreshHeader(peer);
  }

  function onClosed({ reason }) {
    state.connected = false;
    for (const peer of state.peers.values()) {
      peer.online = false;
      resetSession(peer);
    }
    state.me.keyPair = null;
    state.me.identity = null;
    setConnStatus(false, '연결 끊김');
    showBanner(`서버와 연결이 끊어졌습니다: ${reason}. 다시 접속하면 새 키 쌍으로 시작합니다.`, 'error', true);
    renderPeers();
    refreshHeader(activePeer());
  }

  // ------------------------------------------------------------------------
  // 접속 / 나가기
  // ------------------------------------------------------------------------

  function defaultServerUrl() {
    if (location.protocol === 'http:' || location.protocol === 'https:') {
      return `${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}/ws`;
    }
    return 'ws://localhost:8000/ws';
  }

  async function readCertificate(file) {
    if (!file || file.size > 16 * 1024) {
      throw new Error('16KB 이내의 공개 인증서 PEM 파일을 선택하세요.');
    }
    const pem = (await file.text()).replace(/\r\n/g, '\n').trim() + '\n';
    if (!/^-----BEGIN CERTIFICATE-----\n(?:[A-Za-z0-9+/]{64}\n)*[A-Za-z0-9+/]{1,64}={0,2}\n-----END CERTIFICATE-----\n$/.test(pem)) {
      throw new Error('공개 인증서 한 장이 담긴 PEM 파일을 선택하세요.');
    }
    return pem;
  }

  async function login(ev) {
    ev.preventDefault();
    if (el.loginButton.disabled) return;
    const nickname = el.nickname.value.trim();
    const url = el.serverUrl.value.trim();
    const authMode = el.authMode.value;
    if (!NICK_RE.test(nickname)) {
      el.loginError.textContent = '닉네임은 2~20자의 한글, 영문, 숫자, _, - 만 쓸 수 있습니다.';
      return;
    }
    if (!/^wss?:\/\/\S+$/.test(url)) {
      el.loginError.textContent = '서버 주소는 ws:// 또는 wss:// 로 시작해야 합니다.';
      return;
    }

    el.loginError.textContent = '';
    el.loginButton.disabled = true;
    el.loginButton.textContent = '접속 중…';
    const s = newState();
    try {
      const certificate = await readCertificate(el.certificate.files[0]);
      let identity = null;
      if (authMode === 'certificate') {
        const key = el.signingKey.files[0];
        const trust = el.trustList.files[0];
        if (!key || !trust || key.size > 4096 || trust.size > 65536) {
          throw new Error('서명 개인키와 신뢰 목록 파일을 확인하세요.');
        }
        identity = await A.loadIdentity(nickname, certificate, await key.text(), await trust.text());
      }
      const keyPair = await C.generateKeyPair();
      const publicRaw = await C.exportPublicKey(keyPair.publicKey);
      s.me = { id: nickname, keyPair, publicRaw, publicB64: C.b64encode(publicRaw), identity };
      s.relay = new RelayClient();
      s.relay
        .on('peer_online', (d) => state === s && onPeerOnline(d))
        .on('peer_offline', (d) => state === s && onPeerOffline(d))
        .on('message', (d) => state === s && onMessage(d))
        .on('close', (d) => state === s && onClosed(d))
        .on('server_error', (d) => state === s && showBanner(`서버 오류: ${d.reason}`, 'error'));

      const { users } = await s.relay.connect(url, nickname, s.me.publicB64, certificate);
      state = s;
      state.connected = true;
      for (const u of users) {
        if (u.id !== nickname && NICK_RE.test(u.id)) state.peers.set(u.id, newPeer(u.id, u.pubkey, u.certificate));
      }
      enterChat();
    } catch (err) {
      if (s.relay) s.relay.close();
      el.loginError.textContent = err.message;
    } finally {
      el.signingKey.value = '';
      el.loginButton.disabled = false;
      el.loginButton.textContent = '접속';
    }
  }

  function logout() {
    if (!state) return;
    const s = state;
    state = null; // 이후 도착하는 이벤트는 무시된다
    s.me.identity = null;
    s.relay.close('나가기');
    showLogin(s.me.id);
  }

  // ------------------------------------------------------------------------
  // 브라우저 대화 기록
  // ------------------------------------------------------------------------

  function canArchive(entry) {
    return H.isMessage(entry) && (entry.kind === 'in' || (entry.status === 'delivered' && !entry.tamper));
  }

  function showHistory(snapshot = null) {
    historyView = { snapshot, busy: false };
    const saving = !!snapshot;
    el.historyTitle.textContent = saving ? '대화 기록 저장' : '저장된 대화';
    el.historySubmit.textContent = saving ? '암호화해 저장' : '열기';
    el.historySaveHelp.hidden = !saving;
    el.historyChoose.hidden = saving;
    el.historyConfirmField.hidden = !saving;
    el.historyDelete.hidden = saving;
    clearHistoryPreview();
    el.historyStatus.textContent = '';
    el.historyForm.reset();
    if (saving) el.historyRecord.replaceChildren();
    else listHistory();
    updateHistoryControls();
    el.historyDialog.showModal();
  }

  function saveConversation() {
    const peer = activePeer();
    if (!peer) return;
    const entries = peer.entries.filter(canArchive).slice(-H.MAX_MESSAGES)
      .map(({ kind, time, text }) => ({ kind, time, text }));
    if (entries.length) showHistory({ me: state.me.id, peer: peer.id, entries });
  }

  function listHistory() {
    const selected = el.historyRecord.value;
    el.historyStatus.textContent = '';
    el.historyRecord.replaceChildren();
    try {
      const ids = Object.keys(localStorage)
        .filter((key) => key.startsWith(HISTORY_PREFIX))
        .map((key) => key.slice(HISTORY_PREFIX.length))
        .filter((id) => HISTORY_ID_RE.test(id))
        .sort().reverse();
      el.historyRecord.replaceChildren(...ids.map((id) => {
        const option = textEl('option', '', new Date(Number(id.slice(0, 13))).toLocaleString());
        option.value = id;
        return option;
      }));
      if (ids.includes(selected)) el.historyRecord.value = selected;
      if (!ids.length) el.historyStatus.textContent = '저장된 대화가 없습니다.';
    } catch {
      el.historyStatus.textContent = '이 브라우저의 로컬 저장소를 열 수 없습니다.';
    }
  }

  function updateHistoryControls() {
    const busy = historyView.busy;
    const available = !!(historyView.snapshot || el.historyRecord.value);
    el.historyForm.hidden = !available;
    el.historySubmit.disabled = busy || !available;
    el.historyDelete.disabled = busy || !el.historyRecord.value;
    el.historyPassword.disabled = busy || !available;
    el.historyConfirm.disabled = busy;
    el.historyRecord.disabled = busy || !el.historyRecord.value;
  }

  function clearHistoryPreview() {
    el.historyPreview.textContent = '';
    el.historyPreview.hidden = true;
  }

  async function submitHistory(ev) {
    ev.preventDefault();
    const view = historyView;
    if (!view || el.historySubmit.disabled) return;
    const password = el.historyPassword.value;
    const id = el.historyRecord.value;
    if (view.snapshot && (password.trim().length < 15 || password !== el.historyConfirm.value)) {
      el.historyStatus.textContent = '15자 이상인 기록 암호를 두 칸에 동일하게 입력하세요.';
      return;
    }
    const current = () => el.historyDialog.open && historyView === view;
    view.busy = true;
    updateHistoryControls();
    clearHistoryPreview();
    el.historyPassword.value = '';
    el.historyConfirm.value = '';
    el.historyStatus.textContent = '처리 중…';
    try {
      if (view.snapshot) {
        const archiveId = `${Date.now()}-${crypto.randomUUID()}`;
        const sealed = await H.seal(archiveId, view.snapshot, password);
        if (!current()) return;
        localStorage.setItem(HISTORY_PREFIX + archiveId, sealed);
        view.snapshot = null;
        el.historySubmit.textContent = '저장 완료';
        el.historyStatus.textContent = '대화를 암호화해 저장했습니다.';
      } else {
        if (!HISTORY_ID_RE.test(id)) return;
        const key = HISTORY_PREFIX + id;
        const stored = localStorage.getItem(key);
        const record = await H.open(id, stored, password);
        if (!current()) return;
        if (localStorage.getItem(key) !== stored) throw new Error('기록이 변경되었습니다');
        const lines = record.entries.map(({ kind, time, text }) =>
          `${new Date(time).toLocaleString()} · ${kind === 'out' ? record.me : record.peer}\n${text}`);
        el.historyPreview.textContent = [`${record.me} ↔ ${record.peer}`, ...lines].join('\n\n');
        el.historyPreview.hidden = false;
        el.historyStatus.textContent = '';
      }
    } catch {
      if (current()) {
        el.historyStatus.textContent = view.snapshot
          ? '대화를 저장할 수 없습니다. 브라우저의 저장 권한이나 남은 용량을 확인하세요.'
          : '기록을 열 수 없습니다. 암호와 저장 상태를 확인하세요.';
      }
    } finally {
      if (current()) {
        view.busy = false;
        updateHistoryControls();
      }
    }
  }

  function deleteHistory() {
    const id = el.historyRecord.value;
    if (el.historyDelete.disabled || !HISTORY_ID_RE.test(id)) return;
    if (!window.confirm('선택한 대화 기록을 이 브라우저에서 삭제할까요?')) return;
    clearHistoryPreview();
    el.historyForm.reset();
    try {
      localStorage.removeItem(HISTORY_PREFIX + id);
      listHistory();
      el.historyStatus.textContent = '이 브라우저에서 기록을 삭제했습니다.';
    } catch {
      el.historyStatus.textContent = '이 브라우저에서 기록을 삭제할 수 없습니다.';
    }
    updateHistoryControls();
  }

  function showLogin(nickname) {
    el.chatView.hidden = true;
    el.loginView.hidden = false;
    if (nickname) el.nickname.value = nickname;
    el.nickname.focus();
  }

  function enterChat() {
    el.loginView.hidden = true;
    el.chatView.hidden = false;
    el.meName.textContent = state.me.id;
    el.myPubkey.value = state.me.publicB64;
    el.tamperMode.value = 'none';
    hideBanner();
    setConnStatus(true, '연결됨');
    renderPeers();
    renderConversation();
  }

  // ------------------------------------------------------------------------
  // 화면 그리기
  // ------------------------------------------------------------------------

  function textEl(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    node.textContent = text;
    return node;
  }

  function formatTime(ms) {
    return new Date(ms).toLocaleTimeString('ko-KR', { hour: '2-digit', minute: '2-digit' });
  }

  function setConnStatus(ok, text) {
    el.connDot.className = `dot ${ok ? 'on' : 'off'}`;
    el.connText.textContent = text;
  }

  function showBanner(text, level, withReconnect) {
    el.banner.replaceChildren(textEl('span', '', text));
    if (withReconnect) {
      const btn = textEl('button', 'secondary', '다시 접속');
      btn.type = 'button';
      btn.addEventListener('click', () => {
        const nickname = state ? state.me.id : '';
        state = null;
        showLogin(nickname);
      });
      el.banner.append(btn);
    }
    el.banner.className = `banner ${level}`;
    el.banner.hidden = false;
  }

  function hideBanner() {
    el.banner.hidden = true;
    el.banner.replaceChildren();
  }

  function renderPeers() {
    const peers = [...state.peers.values()].sort(
      (a, b) => (Number(b.online) - Number(a.online)) || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0),
    );
    el.peerList.replaceChildren(...peers.map((peer) => {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'peer' + (peer.id === state.activeId ? ' active' : '') + (peer.online ? '' : ' offline');
      btn.dataset.peer = peer.id;
      btn.append(textEl('span', `dot ${peer.online ? 'on' : 'off'}`, ''));
      btn.append(textEl('span', 'peer-name', peer.id));
      if (peer.unread > 0) btn.append(textEl('span', 'unread', String(peer.unread)));
      btn.addEventListener('click', () => selectPeer(peer.id));
      const li = document.createElement('li');
      li.append(btn);
      return li;
    }));
    el.peerEmpty.hidden = state.peers.size > 0;
  }

  function selectPeer(id) {
    const peer = state.peers.get(id);
    if (!peer) return;
    if (state.activeId !== id) {
      el.safetyForm.reset();
      el.safetyError.textContent = '';
      el.messageInput.value = '';
    }
    state.activeId = id;
    peer.unread = 0;
    renderPeers();
    renderConversation();
    if (peer.online && state.connected) preparePeer(peer);
    el.messageInput.focus();
  }

  function renderConversation() {
    const peer = activePeer();
    el.placeholder.hidden = !!peer;
    el.convHeader.hidden = !peer;
    el.messages.hidden = !peer;
    el.sendForm.hidden = !peer;
    if (!peer) return;
    el.messages.replaceChildren(...peer.entries.map(renderEntry));
    refreshHeader(peer);
    scrollToBottom();
  }

  function refreshHeader(peer) {
    if (!peer || peer !== activePeer()) return;
    el.convName.textContent = peer.id;

    let label;
    let cls;
    if (!peer.online) {
      label = '오프라인';
      cls = 'off';
    } else if (peer.authError || peer.keyError) {
      label = peer.authError || '키 오류';
      cls = 'bad';
    } else if (state.me.identity) {
      const verified = canChat(peer);
      label = verified ? '종단간 암호화 · 인증서 확인됨' : '인증서 서명 확인 대기';
      cls = verified ? 'ok' : 'pending';
    } else if (peer.session) {
      const verified = !!peer.verifiedSequences;
      label = verified ? '종단간 암호화 · 안전 번호 확인됨' : '안전 번호 확인 필요';
      cls = verified ? 'ok' : 'pending';
    } else {
      label = '키 계산 중';
      cls = 'pending';
    }
    el.convState.textContent = label;
    el.convState.className = `badge ${cls}`;

    const showSafety = !!(!state.me.identity && peer.session && peer.online);
    el.safety.hidden = !showSafety;
    el.safetyNumber.textContent = showSafety ? peer.session.safetyNumber : '';
    el.safetyForm.hidden = !showSafety || !!peer.verifiedSequences;
    if (el.safetyForm.hidden) {
      el.safetyForm.reset();
      el.safetyError.textContent = '';
    }
    updateComposer();
  }

  function updateComposer() {
    const peer = activePeer();
    const canSend = canChat(peer);
    el.messageInput.disabled = !canSend;
    el.sendButton.disabled = !canSend;
    el.replayButton.disabled = !(canSend && peer.lastSent);
    el.saveHistory.disabled = !peer?.entries.some(canArchive);
    el.messageInput.placeholder = canSend
      ? '메시지 입력 (Enter 전송, Shift+Enter 줄바꿈)'
      : state?.me.identity ? '인증서 서명 확인 후 메시지를 보낼 수 있습니다'
        : peer?.online && peer.session
        ? '안전 번호를 확인하면 메시지를 보낼 수 있습니다'
        : '지금은 메시지를 보낼 수 없습니다';
  }

  function metaText(entry) {
    const parts = [formatTime(entry.time)];
    if (entry.kind === 'out') {
      parts.push(STATUS_LABELS[entry.status]);
      if (entry.tamper) parts.push(`검증 도구: ${TAMPER_LABELS[entry.tamper]}`);
      if (entry.note) parts.push(entry.note);
    } else {
      parts.push('인증 확인됨');
    }
    return parts.join(' · ');
  }

  function renderEntry(entry) {
    const li = document.createElement('li');
    li.className = `entry ${entry.kind}${entry.level ? ` ${entry.level}` : ''}${entry.tamper ? ' tampered' : ''}`;
    if (entry.kind === 'system') {
      li.append(textEl('div', 'system-text', entry.text));
    } else {
      const bubble = document.createElement('div');
      bubble.className = 'bubble';
      bubble.append(textEl('div', 'text', entry.text));
      bubble.append(textEl('div', 'meta', metaText(entry)));
      li.append(bubble);
    }
    if (entry.wire) {
      const details = document.createElement('details');
      details.className = 'wire';
      details.append(textEl('summary', '', entry.kind === 'out' || entry.wire.type === 'relay'
        ? '서버로 보낸 데이터'
        : '서버에서 받은 데이터'));
      details.append(textEl('pre', '', JSON.stringify(entry.wire, null, 2)));
      li.append(details);
    }
    entry.node = li;
    return li;
  }

  function addEntry(peer, entry) {
    if (entry.time === undefined) entry.time = Date.now();
    peer.entries.push(entry);
    if (state && peer.id === state.activeId) {
      el.messages.append(renderEntry(entry));
      scrollToBottom();
      updateComposer();
    } else if (state && (entry.kind === 'in' || entry.level === 'error')) {
      peer.unread += 1;
      renderPeers();
    }
  }

  function updateEntry(entry) {
    const old = entry.node;
    if (old && old.parentNode) old.replaceWith(renderEntry(entry));
  }

  function scrollToBottom() {
    el.messages.scrollTop = el.messages.scrollHeight;
  }

  // ------------------------------------------------------------------------
  // 시작
  // ------------------------------------------------------------------------

  function init() {
    el.serverUrl.value = defaultServerUrl();

    if (!C.isAvailable()) {
      el.loginError.textContent =
        '이 주소에서는 브라우저 암호화 기능(Web Crypto)을 쓸 수 없습니다. '
        + 'client/index.html 파일을 직접 열거나 localhost 또는 HTTPS 주소로 열어 주세요.';
      el.loginButton.disabled = true;
      el.loginHistory.disabled = true;
      return;
    }

    el.loginForm.addEventListener('submit', login);
    el.authMode.addEventListener('change', () => {
      el.identityFiles.hidden = el.authMode.value !== 'certificate';
    });
    el.logoutButton.addEventListener('click', logout);
    el.replayButton.addEventListener('click', replayLast);
    el.sendForm.addEventListener('submit', (ev) => {
      ev.preventDefault();
      sendCurrent();
    });
    el.messageInput.addEventListener('keydown', (ev) => {
      // 한글 조합 중 Enter는 글자 확정용이므로 전송하지 않는다
      if (ev.key === 'Enter' && !ev.shiftKey && !ev.isComposing && ev.keyCode !== 229) {
        ev.preventDefault();
        sendCurrent();
      }
    });
    el.safetyForm.addEventListener('submit', verifySafetyNumber);
    el.saveHistory.addEventListener('click', saveConversation);
    el.loginHistory.addEventListener('click', () => showHistory());
    el.chatHistory.addEventListener('click', () => showHistory());
    el.historyClose.addEventListener('click', () => el.historyDialog.close());
    el.historyDialog.addEventListener('close', () => {
      historyView = null;
      el.historyForm.reset();
      clearHistoryPreview();
    });
    el.historyRecord.addEventListener('change', () => {
      clearHistoryPreview();
      el.historyPassword.value = '';
      el.historyStatus.textContent = '';
    });
    el.historyForm.addEventListener('submit', submitHistory);
    el.historyDelete.addEventListener('click', deleteHistory);
    window.addEventListener('storage', ({ key }) => {
      if (!el.historyDialog.open || !historyView || !el.historySaveHelp.hidden) return;
      if (key === null || key.startsWith(HISTORY_PREFIX)) {
        clearHistoryPreview();
        listHistory();
        updateHistoryControls();
      }
    });
    el.nickname.focus();
  }

  init();
})();
