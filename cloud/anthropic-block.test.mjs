// SPDX-License-Identifier: AGPL-3.0-only
import test from 'node:test';
import assert from 'node:assert/strict';
import { build } from 'esbuild';
import { Miniflare, convertV4MiniflareOptions } from 'miniflare';
import {
  ANTHROPIC_PRIVATE_ROBOTS_TXT,
  anthropicBlockedResponse,
  isBlockedAnthropicRequest,
} from './anthropic-block.mjs';

function makeRequest(path, { method = 'GET', headers = {}, cf } = {}) {
  const req = new Request(`https://agentdock.cbnv.top${path}`, { method, headers });
  if (cf !== undefined) Object.defineProperty(req, 'cf', { value: cf, configurable: true });
  return req;
}

test('unit: detects Anthropic/Claude crawler UAs, AS399358, and official IPv4/IPv6/mapped CIDRs', async () => {
  const blockedUas = [
    'Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)',
    'Mozilla/5.0 (compatible; Claude-SearchBot/1.0)',
    'Mozilla/5.0 (compatible; cLaUdE-uSeR/1.0)',
    'Mozilla/5.0 (compatible; Claude-Web/1.0)',
    'anthropic-ai',
  ];
  for (const ua of blockedUas) {
    assert.equal(isBlockedAnthropicRequest(makeRequest('/', { headers: { 'User-Agent': ua } })), true, ua);
  }
  for (const asn of [399358, '399358']) {
    assert.equal(isBlockedAnthropicRequest(makeRequest('/', { cf: { asn } })), true, String(asn));
  }
  const blockedIps = [
    '160.79.104.0', '160.79.111.255', '153.61.208.192', '153.61.224.2',
    '216.73.216.10', '34.162.244.71', '136.79.143.251',
    '2607:6bc0::1', '[2607:6bc0::1]', '[2607:6bc0::1]:443', '160.79.104.5:12345', '::ffff:160.79.104.5', '::ffff:a04f:6805',
  ];
  for (const ip of blockedIps) {
    assert.equal(isBlockedAnthropicRequest(makeRequest('/', { headers: { 'CF-Connecting-IP': ip } })), true, ip);
  }
  const allowedIps = ['160.79.103.255', '160.79.112.0', '216.73.215.255', '216.73.220.0', '2607:6bc1::1', '8.8.8.8'];
  for (const ip of allowedIps) {
    assert.equal(
      isBlockedAnthropicRequest(makeRequest('/', { headers: { 'CF-Connecting-IP': ip, 'User-Agent': 'Mozilla/5.0' }, cf: { asn: 13335 } })),
      false,
      ip,
    );
  }
  const headRes = anthropicBlockedResponse(makeRequest('/', { method: 'HEAD' }));
  assert.equal(headRes.status, 403);
  assert.equal(await headRes.text(), '');
  assert.equal(headRes.headers.get('access-control-allow-origin'), null);
  assert.equal(headRes.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(headRes.headers.get('strict-transport-security'), 'max-age=31536000');
  assert.match(ANTHROPIC_PRIVATE_ROBOTS_TXT, /User-agent: ClaudeBot/);
});

test('worker integration: blocks Anthropic requests end-to-end and serves robots.txt', { timeout: 60000 }, async t => {
  const { outputFiles } = await build({
    entryPoints: [new URL('./index.mjs', import.meta.url).pathname.replace(/^\/([A-Z]:)/, '$1')],
    bundle: true,
    write: false,
    format: 'esm',
    platform: 'browser',
    target: 'es2022',
    external: ['cloudflare:workers'],
  });
  const origin = 'https://bridge.example.test';
  const instance = new Miniflare(convertV4MiniflareOptions({
    name: 'gateway',
    modules: [{ type: 'ESModule', path: 'index.mjs', contents: outputFiles[0].text }],
    compatibilityDate: '2026-10-28',
    compatibilityFlags: ['nodejs_compat', 'global_fetch_strictly_public'],
    durableObjects: {
      RELAY: { className: 'BridgeRelay', useSQLite: true },
      AUTH: { className: 'AuthCoordinator', useSQLite: true },
      RATE_LIMITER: { className: 'RateLimiter', useSQLite: true },
    },
    bindings: { PUBLIC_ORIGIN: origin, BRIDGE_TOKEN: 'a'.repeat(32), OWNER_PASSWORD_HASH: 'pbkdf2-sha256$100000$aa$bb' },
  }));
  t.after(() => instance.dispose());

  for (const [method, path, headers, cf] of [
    ['GET', '/', { 'User-Agent': 'Mozilla/5.0 (compatible; ClaudeBot/1.0)' }, undefined],
    ['GET', '/robots.txt', { 'User-Agent': 'Claude-User/1.0' }, undefined],
    ['POST', '/mcp', { 'User-Agent': 'Claude-SearchBot/1.0', Origin: origin }, undefined],
    ['OPTIONS', '/mcp', { 'User-Agent': 'anthropic-ai', Origin: origin }, undefined],
    ['GET', '/', { 'CF-Connecting-IP': '160.79.104.5' }, undefined],
    ['GET', '/', { 'CF-Connecting-IP': '216.73.216.10' }, undefined],
    ['GET', '/', { 'CF-Connecting-IP': '2607:6bc0::1' }, undefined],
    ['GET', '/', { 'User-Agent': 'Mozilla/5.0' }, { asn: 399358 }],
  ]) {
    const res = await instance.dispatchFetch(`${origin}${path}`, { method, headers, cf, redirect: 'manual' });
    assert.equal(res.status, 403, `${method} ${path}`);
    assert.equal(res.headers.get('access-control-allow-origin'), null);
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
  }

  const robots = await instance.dispatchFetch(`${origin}/robots.txt`, {
    headers: { 'CF-Connecting-IP': '8.8.8.8', 'User-Agent': 'Mozilla/5.0' },
    cf: { asn: 13335 },
  });
  assert.equal(robots.status, 200);
  const text = await robots.text();
  assert.match(text, /User-agent: ClaudeBot\nDisallow: \//);
  assert.match(text, /User-agent: \*\nDisallow: \//);
});
