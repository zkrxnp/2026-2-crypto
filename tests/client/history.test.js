'use strict';

const assert = require('node:assert/strict');
const { test } = require('node:test');
const H = require('../../client/history.js');

test('archive hides plaintext and authenticates the archive and its storage key', async () => {
  const id = 'record-one';
  const password = 'a long archive passphrase';
  const record = {
    me: 'alice',
    peer: 'bob',
    entries: [{ kind: 'in', time: 0, text: '저장할 메시지' }],
  };
  const first = await H.seal(id, record, password);
  const second = await H.seal(id, record, password);
  assert.notEqual(first, second);
  assert.ok(!first.includes(record.entries[0].text));
  assert.deepEqual(await H.open(id, first, password), record);
  await assert.rejects(H.open(id, first, 'wrong archive passphrase'));
  await assert.rejects(H.open('record-two', first, password));

  const damaged = JSON.parse(first);
  damaged.ciphertext = (damaged.ciphertext[0] === 'A' ? 'B' : 'A') + damaged.ciphertext.slice(1);
  await assert.rejects(H.open(id, JSON.stringify(damaged), password));
});

test('archive rejects unknown versions and data outside the history schema', async () => {
  await assert.rejects(H.open('record-one', '{"version":99}', 'a long archive passphrase'));
  await assert.rejects(H.seal('record-one', {
    me: 'alice', peer: 'bob', entries: [{ kind: 'system', time: 0, text: 'excluded' }],
  }, 'a long archive passphrase'));
});
