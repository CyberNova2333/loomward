// SPDX-License-Identifier: AGPL-3.0-only
// This file is part of LoomWard and is licensed under GNU AGPLv3 with Additional Terms (see LICENSE and LICENSE-ADDITIONAL_TERMS-zh-CN.md; ref: LICENSE-ADDITIONAL_TERMS-en.md).
import https from 'node:https';
import path from 'node:path';
import { OUTBOUND_TLS_OPTIONS } from '../packages/shared/src/network-policy.mjs';

async function probeHealthOnce(url, proxy) {
  let agent;
  if (proxy) {
    try {
      const { HttpsProxyAgent } = await import('https-proxy-agent');
      agent = new HttpsProxyAgent(proxy, OUTBOUND_TLS_OPTIONS);
    } catch {
      return { error: 'Invalid proxy configuration.' };
    }
  }
  return new Promise(resolve => {
    let settled = false;
    const done = outcome => {
      if (settled) return;
      settled = true;
      resolve(outcome);
    };
    const req = https.get(url, { agent, ...OUTBOUND_TLS_OPTIONS, timeout: 15000 }, res => {
      const chunks = [];
      let bytes = 0;
      res.on('data', chunk => {
        bytes += chunk.length;
        if (bytes > 65536) {
          req.destroy(new Error('Health response exceeded limit.'));
          return;
        }
        chunks.push(chunk);
      });
      res.on('end', () => {
        try {
          done({ status: res.statusCode, body: JSON.parse(Buffer.concat(chunks).toString('utf8')) });
        } catch {
          done({ status: res.statusCode, error: 'Invalid health response.' });
        }
      });
      res.on('close', () => done({ error: 'Public health request failed.' }));
      res.on('error', () => done({ error: 'Public health request failed.' }));
    });
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', error => {
      const result = { error: 'Public health request failed.' };
      if (String(error.code).startsWith('ERR_SSL_') || String(error.code).startsWith('ERR_TLS_')) {
        result.hint = 'Check the CA trust chain and TLS 1.3 / X25519MLKEM768 support on the gateway and any HTTPS proxy.';
      }
      done(result);
    });
  });
}

export async function fetchHealth(origin, candidates) {
  const url = `${origin.replace(/\/+$/, '')}/healthz`;
  let lastResult = { error: 'Public health request failed.' };
  for (const proxy of candidates) {
    const outcome = await probeHealthOnce(url, proxy);
    if (typeof outcome.status === 'number') return outcome;
    lastResult = outcome;
  }
  return lastResult;
}

const isMainScript = Boolean(process.argv[1]) && (
  process.platform === 'win32'
    ? path.resolve(process.argv[1]).toLowerCase() === path.resolve(import.meta.filename).toLowerCase()
    : path.resolve(process.argv[1]) === path.resolve(import.meta.filename)
);
if (isMainScript) {
  const origin = new URL(process.argv[2]);
  if (origin.protocol !== 'https:' || origin.username || origin.password || origin.pathname !== '/' || origin.search || origin.hash) {
    throw new Error('A valid HTTPS gateway origin is required.');
  }
  console.log(JSON.stringify(await fetchHealth(origin.origin, [process.argv[3] || null])));
}
