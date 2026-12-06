// SPDX-License-Identifier: AGPL-3.0-only
// This file is part of LoomWard (织盾) and is licensed under GNU AGPLv3 with Additional Terms (see LICENSE and LICENSE-ADDITIONAL_TERMS-zh-CN.md; ref: LICENSE-ADDITIONAL_TERMS-en.md).
import { DurableObject } from 'cloudflare:workers';
import { json } from './security.mjs';

export class RateLimiter extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.ctx = ctx;
    this.env = env;
    this.nextCleanup = 0;
    this.limitCalls = 0;
    ctx.storage.sql.exec('CREATE TABLE IF NOT EXISTS rate_limits (key TEXT PRIMARY KEY, count INTEGER NOT NULL, until INTEGER NOT NULL)');
    ctx.storage.sql.exec('CREATE INDEX IF NOT EXISTS rate_limits_until ON rate_limits(until)');
  }

  async fetch(request) {
    const pathname = new URL(request.url).pathname;
    if (pathname === '/limit' && request.method === 'POST') return this.limit(request);
    return json({ error: 'Not found.' }, 404);
  }

  async limit(request) {
    let value;
    try {
      value = await request.json();
    } catch {
      return json({ error: 'Invalid limiter input.' }, 400);
    }
    if (
      !value
      || typeof value !== 'object'
      || Array.isArray(value)
      || typeof value.key !== 'string'
      || !/^[a-z0-9:-]{1,160}$/.test(value.key)
      || !Number.isInteger(value.maximum)
      || value.maximum < 1
      || value.maximum > 1000
      || !Number.isInteger(value.seconds)
      || value.seconds < 1
      || value.seconds > 86400
    ) {
      return json({ error: 'Invalid limiter input.' }, 400);
    }
    const now = Date.now();
    const result = this.ctx.storage.transactionSync(() => {
      const row = this.ctx.storage.sql.exec('SELECT count, until FROM rate_limits WHERE key = ?', value.key).toArray()[0];
      const active = row && row.until > now;
      const count = active ? row.count : 0;
      const until = active ? row.until : now + value.seconds * 1000;
      if (count >= value.maximum) return { allowed: false, retryAfter: Math.max(1, Math.ceil((until - now) / 1000)) };
      this.ctx.storage.sql.exec(
        'INSERT INTO rate_limits(key, count, until) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET count = excluded.count, until = excluded.until',
        value.key,
        count + 1,
        until,
      );
      return { allowed: true, retryAfter: 0 };
    });
    this.limitCalls += 1;
    if (now >= this.nextCleanup || this.limitCalls >= 500) {
      this.nextCleanup = now + 300000;
      this.limitCalls = 0;
      this.ctx.storage.sql.exec('DELETE FROM rate_limits WHERE until <= ?', now);
    }
    return json(result);
  }
}
