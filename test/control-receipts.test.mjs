import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { TransientReceipts, StopReceipts, RequestReceipts } from '../local/receipts.mjs';
import { digest } from '../local/request-policy.mjs';

const frame = (clientId, id, method = 'ping') => ({ id, authorization: { clientId }, body: { jsonrpc: '2.0', id, method } });

test('ordinary control receipts are fair per client, client-scoped, and bounded after expiry', () => {
  let now = 1000;
  const cache = new TransientReceipts({ now: () => now, maximum: 12, perClientMaximum: 3 });
  const original = frame('noisy-client', 'same-id');
  for (const message of [original, frame('noisy-client', 'second'), frame('noisy-client', 'third')]) assert.equal(cache.claim(message).acquired, true);
  assert.equal(cache.claim(frame('noisy-client', 'fourth')).reason, 'control_client_capacity');
  assert.equal(cache.claim(original).reason, 'already_attempted');
  assert.equal(cache.claim({ ...original, body: { ...original.body, method: 'initialize' } }).reason, 'request_id_conflict');
  assert.equal(cache.claim(frame('independent-client', 'same-id')).acquired, true);
  for (let index = 0; index < 100; index++) cache.claim(frame(`client-${index}`, 'first'));
  assert.equal(cache.records.size, 12);
  assert.ok(cache.clients.size <= 12);
  assert.equal(cache.claim(frame('new-client', 'first')).reason, 'control_capacity');
  now += 120001;
  assert.equal(cache.claim(frame('noisy-client', 'fresh')).acquired, true);
  assert.equal(cache.records.size, 1);
  assert.equal(cache.clients.size, 1);
});

test('stop receipts retain recent duplicate conflicts without a capacity rejection', () => {
  const cache = new StopReceipts({ now: () => 1000, maximum: 2 });
  const original = frame('owner-client', 'stop-1', 'stop_command');
  assert.equal(cache.claim(original).acquired, true);
  assert.equal(cache.claim(original).reason, 'already_attempted');
  assert.equal(cache.claim({ ...original, body: { ...original.body, id: 'changed' } }).reason, 'request_id_conflict');
  for (let index = 0; index < 100; index++) assert.equal(cache.claim(frame(`client-${index}`, `stop-${index}`, 'stop_command')).acquired, true);
  assert.equal(cache.records.size, 2);
  assert.equal(cache.clients.size, 2);
  // The bounded old record has been evicted. A repeated stop is harmless and
  // is still checked against the current job owner by the runtime.
  assert.equal(cache.claim(original).acquired, true);
  assert.equal(cache.records.size, 2);
});

test('RequestReceipts evicts expired entries before enforcing maximum capacity and rejects oversized receipt files', async t => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'agentdock-receipts-test-'));
  t.after(async () => {
    await fs.rm(dir, { recursive: true, force: true });
  });
  let now = 1_700_000_000_000;
  const receipts = new RequestReceipts(dir, { now: () => now, maximum: 2 });
  const req1 = { id: 'req-1', authorization: { clientId: 'c1' }, body: { jsonrpc: '2.0', id: '1', method: 'tools/call', params: { name: 'read_file' } } };
  const req2 = { id: 'req-2', authorization: { clientId: 'c1' }, body: { jsonrpc: '2.0', id: '2', method: 'tools/call', params: { name: 'read_file' } } };
  const req3 = { id: 'req-3', authorization: { clientId: 'c1' }, body: { jsonrpc: '2.0', id: '3', method: 'tools/call', params: { name: 'read_file' } } };
  assert.equal((await receipts.claim(req1)).acquired, true);
  assert.equal((await receipts.claim(req2)).acquired, true);
  now += 24 * 60 * 60 * 1000 + 1000;
  // Must evict expired receipts even before next hourly cleanup window elapses.
  assert.equal((await receipts.claim(req3)).acquired, true);

  const oversizedReq = { id: 'req-big', authorization: { clientId: 'c1' }, body: { jsonrpc: '2.0', id: '4', method: 'tools/call', params: { name: 'read_file' } } };
  await fs.writeFile(path.join(receipts.directory, `${digest(oversizedReq.id)}.json`), 'x'.repeat(600));
  assert.deepEqual(await receipts.claim(oversizedReq), { acquired: false, reason: 'duplicate_or_incomplete' });
});

test('a full durable ledger does not rescan live receipts and frees the earliest slot', async t => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'lw-receipt-capacity-'));
  t.after(() => fs.rm(dir, { recursive: true, force: true }));
  const day = 24 * 60 * 60 * 1000;
  let now = Date.now();
  const ledger = new RequestReceipts(dir, { now: () => now, maximum: 2 });
  await ledger.claim({ id: 'first' });
  now += 500;
  await ledger.claim({ id: 'second' });
  now += day - 501;
  // A restarted connector reconstructs capacity and expiry from disk.
  const current = new RequestReceipts(dir, { now: () => now, maximum: 2 });
  await current.ready;
  const cleanup = t.mock.method(current, 'cleanup');
  for (let i = 0; i < 3; i++) {
    await assert.rejects(current.withCapacity(() => {}), /capacity/);
    await assert.rejects(current.claim({ id: 'next' }), /capacity/);
  }
  assert.equal((await current.claim({ id: 'first' })).reason, 'already_attempted');
  now += 2;
  assert.deepEqual(await current.inspect({ id: 'first' }), { acquired: true });
  await current.withCapacity(() => {});
  assert.equal((await current.claim({ id: 'next' })).acquired, true);
  assert.equal((await current.claim({ id: 'second' })).reason, 'already_attempted');
  assert.equal(cleanup.mock.callCount(), 0);
  assert.equal((await fs.readdir(current.directory)).length, 2);
});


test('the last durable slot stays with the approving request and is released on every exit', async t => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'lw-receipt-slot-'));
  t.after(() => fs.rm(dir, { recursive: true, force: true }));
  const ledger = new RequestReceipts(dir, { maximum: 1 });
  const entered = Promise.withResolvers(), finish = Promise.withResolvers();
  const pending = ledger.withCapacity(async () => { entered.resolve(); await finish.promise; });
  await entered.promise;
  let otherApproved = false;
  await assert.rejects(ledger.withCapacity(() => { otherApproved = true; }), /capacity/);
  await assert.rejects(ledger.claim({ id: 'other' }), /capacity/);
  assert.equal(otherApproved, false);
  finish.resolve();
  await pending;
  await assert.rejects(ledger.withCapacity(async () => { throw new Error('approval cancelled'); }), /cancelled/);
  let claimLater;
  await ledger.withCapacity(claim => { claimLater = claim; });
  await assert.rejects(claimLater({ id: 'stale' }), /no longer active/);
  assert.deepEqual(await ledger.withCapacity(claim => claim({ id: 'approved' })), { acquired: true });
  assert.equal((await ledger.claim({ id: 'approved' })).reason, 'already_attempted');
});

test('RequestReceipts ignores benign OS metadata dotfiles while rejecting unexpected files', async t => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'lw-receipt-osfiles-'));
  const receiptDir = path.join(dir, 'request-receipts');
  await fs.mkdir(receiptDir, { recursive: true, mode: 0o700 });
  t.after(() => fs.rm(dir, { recursive: true, force: true }));
  await fs.writeFile(path.join(receiptDir, '.DS_Store'), 'junk');
  await fs.writeFile(path.join(receiptDir, 'desktop.ini'), 'junk');
  const ledger = new RequestReceipts(dir, { maximum: 4 });
  await ledger.ready;
  assert.equal((await ledger.claim({ id: 'ok-1' })).acquired, true);

  await fs.writeFile(path.join(receiptDir, 'rogue.json'), '{}');
  await assert.rejects(new RequestReceipts(dir, { maximum: 4 }).ready, /Unexpected receipt entry/);
});
