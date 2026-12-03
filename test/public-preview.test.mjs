// SPDX-License-Identifier: AGPL-3.0-only
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { createOriginClient } from '../packages/console/web/preview/client.mjs';
import { EXAMPLE_REQUEST_ID } from '../packages/console/web/preview/fixtures.mjs';
import { initThemeToggle } from '../packages/console/web/shared/client.mjs';
import { buildPublicPreview, PREVIEW_CSP } from '../scripts/build-public-preview.mjs';

test('公开预览仅返回已登记的原创示例，未知请求和所有写操作闭锁', async () => {
  const client = createOriginClient();
  assert.equal(client.publicPreview, true);
  const snapshot = await client.api('/api/status');
  assert.equal(snapshot.connected, false);
  assert.equal(snapshot.exampleData, true);
  snapshot.approvals.items.length = 0;
  assert.equal((await client.api('/api/status')).approvals.items.length, 1);
  assert.equal((await client.api('/api/approvals/review', { method: 'POST', body: { id: EXAMPLE_REQUEST_ID } })).publicPreview, true);
  for (const [url, options] of [
    ['/api/status?live=1', {}], ['https://example.invalid/api/status', {}], ['/api/status', { body: null }],
    ['/api/capabilities', { method: 'POST', body: { allowExec: true } }],
    ['/api/approvals/approve', { method: 'POST', body: { id: EXAMPLE_REQUEST_ID } }],
    ['/api/auth/passkey/login/options', { method: 'POST', body: {} }],
    ['/api/mcp-servers/probe', { method: 'POST', body: {} }],
    ['/api/plugin-secrets/set', { method: 'POST', body: {} }],
    ['/api/approvals/review', { method: 'POST', body: { id: EXAMPLE_REQUEST_ID, approval: true } }],
    ['/api/approvals/review', { method: 'POST', body: { id: 'other' } }],
    ['/api/status', { method: 'DELETE' }],
  ]) await assert.rejects(client.api(url, options), error => error.code.startsWith('PUBLIC_PREVIEW_'));
  assert.throws(() => client.setTokens({}), /公开只读演示/);
  const statuses = [];
  const stop = client.connectSse('/api/events', { onStatus: status => statuses.push(status) });
  assert.deepEqual(statuses, ['demo']);
  stop();
});

test('拒绝本地存储时仍能初始化及切换主题', () => {
  const beforeWindow = globalThis.window, beforeDocument = globalThis.document;
  try {
    globalThis.window = { get localStorage() { throw new Error('storage disabled'); }, matchMedia: () => ({ matches: true }) };
    globalThis.document = { documentElement: { dataset: {} } };
    const theme = initThemeToggle();
    assert.equal(theme.current(), 'dark');
    assert.equal(theme.toggle(), 'light');
  } finally {
    if (beforeWindow === undefined) delete globalThis.window; else globalThis.window = beforeWindow;
    if (beforeDocument === undefined) delete globalThis.document; else globalThis.document = beforeDocument;
  }
});

test('静态预览只输出浏览器白名单资产、许可与真实可核对回执', async t => {
  const parent = await fs.mkdtemp(path.join(os.tmpdir(), 'loomward-public-preview-test-'));
  t.after(() => fs.rm(parent, { recursive: true, force: true }));
  const site = path.join(parent, 'site');
  await buildPublicPreview({ outDir: site, testBuild: true });
  const info = JSON.parse(await fs.readFile(path.join(site, 'demo-info.json'), 'utf8'));
  assert.equal(info.testBuild, true);
  assert.equal(info.sourceCommit, null);
  assert.equal(info.networkTransport, false);
  assert.equal(info.connectedDevices, 0);
  const html = await fs.readFile(path.join(site, 'index.html'), 'utf8');
  assert.ok(html.includes(PREVIEW_CSP.replaceAll('&', '&amp;').replaceAll('"', '&quot;').replaceAll('<', '&lt;').replaceAll('>', '&gt;')));
  const script = await fs.readFile(path.join(site, 'console.js'), 'utf8');
  assert.doesNotMatch(script, /\bfetch\s*\(|new\s+(?:WebSocket|EventSource)\s*\(/);
  for (const [name, asset] of Object.entries(info.assets)) {
    const bytes = await fs.readFile(path.join(site, name));
    assert.equal(bytes.length, asset.bytes, name);
    assert.equal(createHash('sha256').update(bytes).digest('hex'), asset.sha256, name);
    assert.ok(!name.endsWith('.map'));
  }
  await assert.rejects(buildPublicPreview({ outDir: site, testBuild: true }), /Output already exists/);
  await assert.rejects(buildPublicPreview({ outDir: new URL('../public-preview-forbidden', import.meta.url).pathname, testBuild: true }), /outside the source repository/);
});
