/* 대화 기록의 저장용 암호화. 접속 키 및 중계 프로토콜과 독립적이다. */
(function (root) {
  'use strict';

  const C = typeof module === 'undefined' ? root.E2EECrypto : require('./crypto.js');
  const subtle = root.crypto?.subtle;
  const encoder = new TextEncoder();
  const decoder = new TextDecoder('utf-8', { fatal: true });
  const MAX_MESSAGES = 100;
  const MAX_ENVELOPE_LENGTH = 2 * 1024 * 1024;
  const NICK_RE = /^[A-Za-z0-9_가-힣-]{2,20}$/;

  function isMessage(entry) {
    return (entry?.kind === 'in' || entry?.kind === 'out')
      && Number.isSafeInteger(entry.time) && Math.abs(entry.time) <= 8.64e15
      && typeof entry.text === 'string' && entry.text.length <= C.MAX_TEXT_LENGTH;
  }

  function checkRecord(record) {
    if (typeof record?.me !== 'string' || !NICK_RE.test(record.me)
        || typeof record.peer !== 'string' || !NICK_RE.test(record.peer)
        || !Array.isArray(record.entries) || record.entries.length < 1
        || record.entries.length > MAX_MESSAGES || !record.entries.every(isMessage)) {
      throw new Error('대화 기록 형식이 올바르지 않습니다.');
    }
    return record;
  }

  async function deriveKey(password, salt, usage) {
    if (typeof password !== 'string' || password.trim().length < 15 || password.length > 128) {
      throw new Error('기록 암호는 15~128자로 입력하세요.');
    }
    const bytes = encoder.encode(password);
    let material;
    try {
      material = await subtle.importKey('raw', bytes, 'PBKDF2', false, ['deriveKey']);
    } finally {
      bytes.fill(0);
    }
    return subtle.deriveKey(
      { name: 'PBKDF2', salt, hash: 'SHA-256', iterations: 600000 },
      material,
      { name: 'AES-GCM', length: 256 },
      false,
      [usage],
    );
  }

  function cipherParams(id, iv) {
    return { name: 'AES-GCM', iv, additionalData: encoder.encode(`e2ee-chat/history/v1|${id}`), tagLength: 128 };
  }

  async function seal(id, record, password) {
    const { me, peer, entries } = checkRecord(record);
    const salt = root.crypto.getRandomValues(new Uint8Array(16));
    const iv = root.crypto.getRandomValues(new Uint8Array(12));
    const key = await deriveKey(password, salt, 'encrypt');
    const plain = encoder.encode(JSON.stringify({
      me, peer, entries: entries.map(({ kind, time, text }) => ({ kind, time, text })),
    }));
    try {
      const ciphertext = new Uint8Array(await subtle.encrypt(cipherParams(id, iv), key, plain));
      return JSON.stringify({
        version: 1, salt: C.b64encode(salt), iv: C.b64encode(iv), ciphertext: C.b64encode(ciphertext),
      });
    } finally {
      plain.fill(0);
    }
  }

  async function open(id, stored, password) {
    if (typeof stored !== 'string' || stored.length > MAX_ENVELOPE_LENGTH) throw new Error('잘못된 기록');
    const envelope = JSON.parse(stored);
    if (envelope?.version !== 1 || envelope.salt?.length !== 24 || envelope.iv?.length !== 16) {
      throw new Error('지원하지 않는 기록 형식');
    }
    const salt = C.b64decode(envelope.salt);
    const iv = C.b64decode(envelope.iv);
    const ciphertext = C.b64decode(envelope.ciphertext);
    if (salt.length !== 16 || iv.length !== 12 || ciphertext.length <= 16) throw new Error('잘못된 기록');
    const key = await deriveKey(password, salt, 'decrypt');
    const plain = new Uint8Array(await subtle.decrypt(cipherParams(id, iv), key, ciphertext));
    try {
      return checkRecord(JSON.parse(decoder.decode(plain)));
    } finally {
      plain.fill(0);
    }
  }

  const api = { MAX_MESSAGES, isMessage, seal, open };
  if (typeof module === 'undefined') root.ChatHistory = api;
  else module.exports = api;
})(globalThis);
