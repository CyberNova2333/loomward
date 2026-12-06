// SPDX-License-Identifier: AGPL-3.0-only
// This file is part of AgentDock Bridge and is licensed under GNU AGPLv3 with Additional Terms (see LICENSE and LICENSE-ADDITIONAL_TERMS-zh-CN.md; ref: LICENSE-ADDITIONAL_TERMS-en.md).
import fs from 'node:fs/promises';
import { constants } from 'node:fs';
import path from 'node:path';
import { digest } from './request-policy.mjs';

const KEEP_MS = 24 * 60 * 60 * 1000;
const MAX_RECEIPTS = 10000;
const MAX_RECEIPT_BYTES = 512;

const IGNORED_RECEIPT_OS_FILES = new Set(['.DS_Store', 'desktop.ini', 'Thumbs.db']);

async function readReceiptFile(file) {
  const flags = constants.O_RDONLY | (constants.O_NOFOLLOW || 0) | (constants.O_NONBLOCK || 0);
  const handle = await fs.open(file, flags);
  try {
    const stat = await handle.stat();
    if (!stat.isFile() || stat.nlink !== 1) throw new Error('Unexpected receipt entry.');
    if (stat.size > MAX_RECEIPT_BYTES) throw new Error('Invalid receipt size.');
    const buf = Buffer.allocUnsafe(MAX_RECEIPT_BYTES + 1);
    let total = 0;
    while (total < buf.length) {
      const { bytesRead } = await handle.read(buf, total, buf.length - total, total);
      if (bytesRead === 0) break;
      total += bytesRead;
    }
    if (total > MAX_RECEIPT_BYTES) throw new Error('Invalid receipt size.');
    return { stat, raw: buf.subarray(0, total).toString('utf8') };
  } finally {
    await handle.close().catch(() => {});
  }
}

/** Persist intent before invoking a tool. A crashed or completed call is never retried with the same ID. */
export class RequestReceipts {
  constructor(stateDir, { now = Date.now, maximum = MAX_RECEIPTS } = {}) {
    if (!stateDir) throw new Error('A protected state directory is required for replay protection.');
    this.directory = path.join(stateDir, 'request-receipts');
    this.now = now;
    this.maximum = maximum;
    this.records = new Map();
    this.queue = Promise.resolve();
    this.count = 0;
    this.reserved = 0;
    this.ready = this.initialize();
  }
  async initialize() {
    await fs.mkdir(this.directory, { recursive: true, mode: 0o700 });
    if ((await fs.lstat(this.directory)).isSymbolicLink()) throw new Error('Receipt directory must not be a link.');
    await this.cleanup();
  }
  async cleanup() {
    const directory = await fs.opendir(this.directory);
    const now = this.now();
    const records = new Map();
    let nextExpiry = Infinity;
    for await (const entry of directory) {
      if (entry.isFile() && IGNORED_RECEIPT_OS_FILES.has(entry.name)) continue;
      if (!entry.isFile() || !/^[a-f0-9]{64}\.json$/.test(entry.name)) throw new Error('Unexpected receipt entry.');
      const file = path.join(this.directory, entry.name);
      const { stat, raw } = await readReceiptFile(file);
      let receipt;
      try { receipt = JSON.parse(raw); } catch { /* Partial receipt without valid JSON; kept until KEEP_MS elapses. */ }
      const expiry = Number.isSafeInteger(receipt?.expiresAt) ? receipt.expiresAt : stat.mtimeMs + KEEP_MS;
      if (expiry < now) await fs.unlink(file);
      else {
        if (records.size >= this.maximum) throw new Error('Receipt storage limit reached.');
        records.set(entry.name.slice(0, 64), expiry);
        nextExpiry = Math.min(nextExpiry, expiry);
      }
    }
    this.records = records;
    this.count = records.size;
    this.nextExpiry = nextExpiry;
    this.nextCleanup = now + 3600000;
  }
  exclusive(operation) {
    const action = this.queue.then(async () => { await this.ready; return operation(); });
    this.queue = action.catch(() => {});
    return action;
  }
  async refresh(now) {
    if (now > this.nextCleanup) return this.cleanup();
    if (now <= this.nextExpiry) return;
    let nextExpiry = Infinity;
    for (const [hash, expiry] of this.records) {
      if (expiry < now) {
        await fs.unlink(path.join(this.directory, `${hash}.json`)).catch(error => { if (error.code !== 'ENOENT') throw error; });
        this.records.delete(hash);
        this.count = this.records.size;
      } else nextExpiry = Math.min(nextExpiry, expiry);
    }
    this.nextExpiry = nextExpiry;
  }
  async withCapacity(authorizeAndClaim) {
    const slot = { active: false };
    await this.exclusive(async () => {
      await this.refresh(this.now());
      if (this.count + this.reserved >= this.maximum) throw new Error('Receipt storage capacity reached.');
      this.reserved++;
      slot.active = true;
    });
    try {
      return await authorizeAndClaim(message => this.#claim(message, slot));
    } finally {
      this.#release(slot);
    }
  }
  #release(slot) {
    if (slot?.active) {
      this.reserved--;
      slot.active = false;
    }
  }
  async inspect(message) {
    await this.ready;
    const idHash = digest(message.id);
    if (this.records.get(idHash) < this.now()) await this.exclusive(() => this.refresh(this.now()));
    const file = path.join(this.directory, `${idHash}.json`);
    try {
      const { raw } = await readReceiptFile(file);
      const existing = JSON.parse(raw);
      return { acquired: false, reason: existing?.digest === digest(message) ? 'already_attempted' : 'request_id_conflict' };
    } catch (error) {
      return error.code === 'ENOENT' ? { acquired: true } : { acquired: false, reason: 'duplicate_or_incomplete' };
    }
  }
  claim(message) {
    return this.#claim(message);
  }
  #claim(message, slot) {
    return this.exclusive(async () => {
      if (slot && !slot.active) throw new Error('Receipt reservation is no longer active.');
      const now = this.now();
      await this.refresh(now);
      const idHash = digest(message.id);
      const file = path.join(this.directory, `${idHash}.json`);
      const bodyHash = digest(message);
      let existing;
      try {
        const { raw } = await readReceiptFile(file);
        existing = JSON.parse(raw);
      } catch (error) { if (error.code !== 'ENOENT') return { acquired: false, reason: 'duplicate_or_incomplete' }; }
      if (existing) return { acquired: false, reason: existing.digest === bodyHash ? 'already_attempted' : 'request_id_conflict' };
      if (!slot && this.count + this.reserved >= this.maximum) throw new Error('Receipt storage capacity reached.');
      const handle = await fs.open(file, 'wx', 0o600).catch(error => { if (error.code === 'EEXIST') return null; throw error; });
      if (!handle) return { acquired: false, reason: 'already_attempted' };
      this.#release(slot);
      this.count++;
      const expiresAt = now + KEEP_MS;
      this.records.set(idHash, expiresAt);
      this.nextExpiry = Math.min(this.nextExpiry, expiresAt);
      try { await handle.writeFile(JSON.stringify({ digest: bodyHash, expiresAt })); await handle.sync(); }
      finally { await handle.close(); }
      return { acquired: true };
    });
  }
}

/** Ordinary controls retain short, client-scoped replay records with fair quotas. */
export class TransientReceipts {
  constructor({ now = Date.now, maximum = 1000, perClientMaximum = Math.min(100, maximum) } = {}) {
    if (!Number.isSafeInteger(maximum) || maximum < 1 || !Number.isSafeInteger(perClientMaximum) || perClientMaximum < 1) throw new Error('Invalid transient receipt limits.');
    this.now = now; this.maximum = maximum; this.perClientMaximum = Math.min(perClientMaximum, maximum);
    this.records = new Map(); this.clients = new Map();
  }
  key(message) { return digest([message.authorization.clientId, message.id]); }
  remove(key) {
    const record = this.records.get(key);
    if (!record) return;
    this.records.delete(key);
    const remaining = this.clients.get(record.client) - 1;
    if (remaining) this.clients.set(record.client, remaining);
    else this.clients.delete(record.client);
  }
  inspect(message) {
    const now = this.now();
    for (const [key, record] of this.records) if (record.expiresAt <= now) this.remove(key);
    const previous = this.records.get(this.key(message));
    return previous ? { acquired: false, reason: previous.digest === digest(message) ? 'already_attempted' : 'request_id_conflict' } : { acquired: true };
  }
  claim(message, { evict = false } = {}) {
    const prior = this.inspect(message);
    if (!prior.acquired) return prior;
    const client = digest(message.authorization.clientId);
    if (!evict && this.records.size >= this.maximum) return { acquired: false, reason: 'control_capacity' };
    if (!evict && (this.clients.get(client) || 0) >= this.perClientMaximum) return { acquired: false, reason: 'control_client_capacity' };
    if (this.records.size >= this.maximum) this.remove(this.records.keys().next().value);
    this.records.set(this.key(message), { client, digest: digest(message), expiresAt: this.now() + 120000 });
    this.clients.set(client, (this.clients.get(client) || 0) + 1);
    return { acquired: true };
  }
}

/** Stop is idempotent and owner-checked by the runtime; cache pressure must not block it. */
export class StopReceipts extends TransientReceipts {
  constructor({ now = Date.now, maximum = 128 } = {}) { super({ now, maximum, perClientMaximum: maximum }); }
  // Retain duplicate/conflicting-ID checks for the most recent bounded window.
  // Repeating an evicted stop is safe: the runtime cannot restart a finished job.
  claim(message) { return super.claim(message, { evict: true }); }
}
