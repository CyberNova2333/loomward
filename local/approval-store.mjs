// SPDX-License-Identifier: AGPL-3.0-only
// This file is part of AgentDock Bridge and is licensed under GNU AGPLv3 with Additional Terms (see LICENSE and LICENSE-ADDITIONAL_TERMS-zh-CN.md; ref: LICENSE-ADDITIONAL_TERMS-en.md).
import fs from 'node:fs/promises';
import { constants } from 'node:fs';
import path from 'node:path';
import { randomUUID } from 'node:crypto';
import { digest } from './request-policy.mjs';

export const APPROVAL_ID = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;
export const REQUEST_FILE = /^([a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})\.request\.json$/;
export const MAX_RECORD_BYTES = 1200000;
export const MAX_APPROVED_RECORD_BYTES = 512;
export class ApprovalRecordTooLargeError extends Error {
  constructor() {
    super('Request exceeds the local approval size limit. Reduce the request arguments or metadata.');
    this.code = 'APPROVAL_RECORD_TOO_LARGE';
  }
}
export async function readJson(file, maximum = MAX_RECORD_BYTES) {
  const flags = constants.O_RDONLY | (constants.O_NOFOLLOW || 0) | (constants.O_NONBLOCK || 0);
  const handle = await fs.open(file, flags);
  try {
    const stat = await handle.stat();
    if (!stat.isFile() || stat.size > maximum) throw new Error('Invalid local approval record.');
    const buf = Buffer.allocUnsafe(maximum + 1);
    let total = 0;
    while (total < buf.length) {
      const { bytesRead } = await handle.read(buf, total, buf.length - total, total);
      if (bytesRead === 0) break;
      total += bytesRead;
    }
    if (total > maximum) throw new Error('Approval record is too large.');
    return JSON.parse(buf.subarray(0, total).toString('utf8'));
  } finally {
    await handle.close().catch(() => {});
  }
}
export const MAX_CLOCK_SKEW_MS = 5000;

export function validRequest(record, expectedId, now) {
  try {
    return !!record && record.id === expectedId && APPROVAL_ID.test(record.id) && Number.isSafeInteger(record.createdAt) && Number.isSafeInteger(record.expiresAt) && record.expiresAt > now && record.createdAt <= now + MAX_CLOCK_SKEW_MS && record.expiresAt - record.createdAt === 300000 && record.request !== null && typeof record.request === 'object' && !Array.isArray(record.request) && record.hash === digest(record.request);
  } catch { return false; }
}
export async function atomicJson(file, value, maximum = MAX_RECORD_BYTES) {
  if (!Number.isSafeInteger(maximum) || maximum < 1 || maximum > MAX_RECORD_BYTES) throw new Error('Invalid approval record size limit.');
  // Measure the bytes we will publish, before creating even a temporary file.
  // Indentation can amplify deeply nested metadata far beyond its wire size.
  const content = JSON.stringify(value);
  if (typeof content !== 'string') throw new Error('Invalid local approval record.');
  if (Buffer.byteLength(content) > maximum) throw new ApprovalRecordTooLargeError();
  const temporary = path.join(path.dirname(file), `.approval-${randomUUID()}.tmp`);
  let handle;
  try {
    handle = await fs.open(temporary, 'wx', 0o600);
    await handle.writeFile(content); await handle.sync(); await handle.close(); handle = null;
    // Publishing is atomic and cannot replace an existing approval.
    await fs.link(temporary, file);
  } finally {
    if (handle) await handle.close().catch(() => {});
    await fs.unlink(temporary).catch(() => {});
  }
}
export async function removeRequest(directory, id) {
  if (!APPROVAL_ID.test(id)) throw new Error('Invalid approval ID.');
  for (const suffix of ['request.json', 'approved.json']) await fs.unlink(path.join(directory, `${id}.${suffix}`)).catch(error => { if (error.code !== 'ENOENT') throw error; });
}
