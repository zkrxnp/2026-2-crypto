'use strict';

const assert = require('node:assert/strict');
const { test } = require('node:test');
const A = require('../../client/peer-auth.js');
const C = require('../../client/crypto.js');

test('proof is bound to both peers, ephemeral keys, and fresh challenges', async () => {
  const keys = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
  const alice = { id: 'alice', publicKey: 'alice-ephemeral', fingerprint: 'alice-cert', nonce: A.challenge() };
  const bob = { id: 'bob', publicKey: 'bob-ephemeral', fingerprint: 'bob-cert', nonce: A.challenge() };
  const proof = await A.sign(keys.privateKey, alice, bob);
  assert.equal(await A.verify(keys.publicKey, proof, alice, bob), true);
  assert.equal(await A.verify(keys.publicKey, proof, bob, alice), false);
  assert.equal(await A.verify(keys.publicKey, proof, alice, { ...bob, nonce: A.challenge() }), false);
  assert.equal(await A.verify(keys.publicKey, proof, alice, { ...bob, publicKey: 'other-key' }), false);
  assert.equal(await A.verify(keys.publicKey, proof, { ...alice, fingerprint: 'other-cert' }, bob), false);
  assert.equal(await A.verify(keys.publicKey, C.b64encode(new Uint8Array(64)), alice, bob), false);
});
