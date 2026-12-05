/* 공개 인증서 고정과 임시 ECDH 세션의 소유 증명 */
(function (root) {
  'use strict';

  const C = typeof module === 'undefined' ? root.E2EECrypto : require('./crypto.js');
  const subtle = root.crypto?.subtle;
  const utf8 = new TextEncoder();
  const keyAlgorithm = { name: 'ECDSA', namedCurve: 'P-256' };
  const signatureAlgorithm = { name: 'ECDSA', hash: 'SHA-256' };
  const HELLO_SEQ = 0;
  const PROOF_SEQ = 1;

  function challenge() {
    return C.b64encode(root.crypto.getRandomValues(new Uint8Array(32)));
  }

  function validChallenge(value) {
    return typeof value === 'string' && value.length === 44
      && /^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$/.test(value);
  }

  function transcript(sender, recipient) {
    const fields = ({ id, publicKey, fingerprint, nonce }) => [id, publicKey, fingerprint, nonce];
    return utf8.encode(JSON.stringify(['e2ee-chat/peer-auth/v1', fields(sender), fields(recipient)]));
  }

  async function sign(privateKey, sender, recipient) {
    const signature = await subtle.sign(signatureAlgorithm, privateKey, transcript(sender, recipient));
    return C.b64encode(new Uint8Array(signature));
  }

  async function verify(publicKey, proof, sender, recipient) {
    if (typeof proof !== 'string' || proof.length !== 88) return false;
    const signature = C.b64decode(proof);
    return signature.length === 64 && subtle.verify(signatureAlgorithm, publicKey, signature, transcript(sender, recipient));
  }

  function parseTrustList(text) {
    const list = JSON.parse(text);
    if (list?.version !== 1 || !Array.isArray(list.certificates)
        || !list.certificates.length || list.certificates.length > 100) {
      throw new Error('신뢰 목록 형식이 올바르지 않습니다.');
    }
    const records = new Map();
    for (const record of list.certificates) {
      if (typeof record?.id !== 'string' || !/^[A-Za-z0-9_가-힣-]{2,20}$/.test(record.id)
          || records.has(record.id) || typeof record.fingerprint !== 'string'
          || !/^[a-f0-9]{64}$/.test(record.fingerprint)
          || typeof record.signingKey !== 'string' || record.signingKey.length > 256
          || !Number.isSafeInteger(record.notBefore) || !Number.isSafeInteger(record.notAfter)
          || record.notBefore >= record.notAfter) {
        throw new Error('신뢰 목록의 인증서 정보가 올바르지 않습니다.');
      }
      records.set(record.id, record);
    }
    return records;
  }

  function isCurrent(record) {
    const now = Date.now();
    return !!record && record.notBefore <= now && now <= record.notAfter;
  }

  async function trustedCertificate(records, id, pem) {
    const record = records.get(id);
    if (!isCurrent(record)) throw new Error('현재 유효한 인증서가 신뢰 목록에 없습니다.');
    const match = typeof pem === 'string' && pem.length <= 16 * 1024
      && /^-----BEGIN CERTIFICATE-----\n([A-Za-z0-9+/=\n]+)-----END CERTIFICATE-----\s*$/.exec(pem.replace(/\r\n/g, '\n'));
    if (!match) throw new Error('상대 인증서 형식이 올바르지 않습니다.');
    const bytes = C.b64decode(match[1].replaceAll('\n', ''));
    const digest = new Uint8Array(await subtle.digest('SHA-256', bytes));
    const fingerprint = Array.from(digest, (byte) => byte.toString(16).padStart(2, '0')).join('');
    if (fingerprint !== record.fingerprint) throw new Error('공개 인증서가 신뢰 목록과 일치하지 않습니다.');
    const verifyKey = await subtle.importKey('spki', C.b64decode(record.signingKey), keyAlgorithm, false, ['verify']);
    return { record, verifyKey };
  }

  async function loadIdentity(id, pem, keyText, trustText) {
    const records = parseTrustList(trustText);
    const own = await trustedCertificate(records, id, pem);
    const match = /^-----BEGIN PRIVATE KEY-----\s+([A-Za-z0-9+/=\s]+)-----END PRIVATE KEY-----$/.exec(keyText.trim());
    if (!match) throw new Error('P-256 PKCS#8 개인키 PEM 파일을 선택하세요.');
    const bytes = C.b64decode(match[1].replace(/\s/g, ''));
    let privateKey;
    try {
      privateKey = await subtle.importKey('pkcs8', bytes, keyAlgorithm, false, ['sign']);
    } finally {
      bytes.fill(0);
    }
    const check = root.crypto.getRandomValues(new Uint8Array(32));
    const proof = await subtle.sign(signatureAlgorithm, privateKey, check);
    if (!await subtle.verify(signatureAlgorithm, own.verifyKey, proof, check)) {
      throw new Error('개인키가 내 공개 인증서와 일치하지 않습니다.');
    }
    return { privateKey, records, record: own.record };
  }

  const api = { HELLO_SEQ, PROOF_SEQ, loadIdentity, trustedCertificate, isCurrent, challenge, validChallenge, sign, verify };
  if (typeof module === 'undefined') root.PeerAuth = api;
  else module.exports = api;
})(globalThis);
