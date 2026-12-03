// SPDX-License-Identifier: AGPL-3.0-only
// 使用真实浏览器验证公开产物的导航、窄屏、凭据及网络边界。
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import { createServer } from 'node:http';
import { chromium } from 'playwright';

const args = process.argv.slice(2);
const options = {};
for (let i = 0; i < args.length; i++) {
  const name = args[i];
  if (!['--site', '--url', '--browser', '--report'].includes(name) || !args[i + 1] || options[name]) throw new Error('Unknown or repeated argument: ' + name);
  options[name] = args[++i];
}
assert.ok(Boolean(options['--site']) !== Boolean(options['--url']), 'Provide --site or --url');
const reportDir = options['--report'] ? path.resolve(options['--report']) : null;
if (reportDir) await fs.mkdir(reportDir, { recursive: true });
const mime = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml', '.json': 'application/json' };
let server, browser;
const report = { success: false, cases: [] };
try {
  let base = options['--url'];
  if (options['--site']) {
    const site = await fs.realpath(options['--site']);
    const manifest = JSON.parse(await fs.readFile(path.join(site, 'demo-info.json'), 'utf8'));
    assert.equal(manifest.networkTransport, false);
    assert.equal(manifest.connectedDevices, 0);
    const allowed = new Set([...Object.keys(manifest.assets), 'demo-info.json']);
    server = createServer(async (req, res) => {
      try {
        const relative = decodeURIComponent(new URL(req.url, 'http://localhost').pathname).replace(/^\//, '') || 'index.html';
        if (req.method !== 'GET' || !allowed.has(relative)) { res.writeHead(404).end(); return; }
        const file = path.join(site, relative);
        const bytes = await fs.readFile(file);
        res.writeHead(200, { 'Content-Type': mime[path.extname(file)] || 'text/plain; charset=utf-8' });
        res.end(bytes);
      } catch { res.writeHead(404).end(); }
    });
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    base = 'http://127.0.0.1:' + server.address().port + '/';
  }
  const origin = new URL(base).origin;
  browser = await chromium.launch({ headless: true, ...(options['--browser'] ? { executablePath: options['--browser'] } : {}) });
  for (const variant of [{ name: 'desktop', width: 1440 }, { name: 'mobile', width: 390 }, { name: 'storage-denied', width: 390, denied: true }]) {
    const context = await browser.newContext({ viewport: { width: variant.width, height: 1000 }, hasTouch: variant.width < 500, isMobile: variant.width < 500 });
    try {
      await context.addInitScript(({ denied }) => {
        window.__previewForbidden = [];
        const forbid = name => function () { window.__previewForbidden.push(name); throw new Error('Forbidden preview API: ' + name); };
        window.fetch = forbid('fetch'); window.WebSocket = forbid('WebSocket'); window.EventSource = forbid('EventSource'); window.XMLHttpRequest = forbid('XMLHttpRequest');
        if (navigator.credentials) {
          navigator.credentials.get = forbid('credentials.get'); navigator.credentials.create = forbid('credentials.create');
        }
        if (denied) Object.defineProperty(window, 'localStorage', { get() { throw new DOMException('Storage unavailable', 'SecurityError'); } });
      }, { denied: Boolean(variant.denied) });
      const page = await context.newPage();
      page.setDefaultTimeout(8000);
      const errors = [], network = [];
      page.on('pageerror', error => errors.push(error.message));
      page.on('request', request => {
        if (request.method() !== 'GET' || new URL(request.url()).origin !== origin || ['fetch', 'xhr', 'websocket', 'eventsource'].includes(request.resourceType())) network.push({ method: request.method(), url: request.url(), type: request.resourceType() });
      });
      await page.goto(base, { waitUntil: 'networkidle' });
      await page.locator('[data-nav-id="overview"]').waitFor({ state: 'attached' });
      assert.ok((await page.locator('body').innerText()).includes('未连接设备'));
      assert.ok((await page.locator('body').innerText()).includes('数据来自内置示例，未读取本机状态目录。'));
      const oldTheme = await page.locator('html').getAttribute('data-theme');
      await page.locator('#lw-theme').click();
      assert.notEqual(await page.locator('html').getAttribute('data-theme'), oldTheme);
      const pages = await page.locator('[data-nav-id]').evaluateAll(items => items.map(item => item.dataset.navId));
      const inspected = [];
      for (const id of pages) {
        if (variant.width < 900) await page.locator('#lw-menu-open').click();
        await page.locator('[data-nav-id="' + id + '"]').click();
        await page.locator('[data-nav-id="' + id + '"][aria-current="page"]').waitFor({ state: 'attached' });
        assert.equal(await page.locator('input:not([type="search"]):enabled, textarea:enabled, select:enabled').count(), 0, id + ': credential or configuration field enabled');
        assert.equal(await page.locator('[data-preview-unavailable]:not(:disabled)').count(), 0);
        const overflow = await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth + 1);
        assert.equal(overflow, false, id + ': horizontal viewport overflow');
        if (id === 'approvals') {
          await page.locator('[data-review-id]').click();
          await page.locator('[role="dialog"]').waitFor();
          assert.ok((await page.locator('[role="dialog"]').innerText()).includes('无 · 演示不授予执行权'));
          assert.equal(await page.locator('[role="dialog"] button:enabled').count(), 1, 'Only close may be enabled');
          await page.locator('#lw-review-cancel').click();
        }
        if (id === 'tools') {
          await page.getByRole('radio', { name: /^控制台 HTTP API/ }).click();
          await page.getByRole('button', { name: '查看内置响应示例', exact: true }).click();
          await page.getByText('内置响应示例（未发送请求）', { exact: true }).waitFor();
        }
        if (reportDir && !variant.denied && ['overview', 'tools', 'approvals'].includes(id)) {
          await page.evaluate(() => { window.scrollTo(0, 0); });
          await page.screenshot({ path: path.join(reportDir, variant.name + '-' + id + '.png'), fullPage: true });
        }
        inspected.push(id);
      }
      assert.deepEqual(errors, [], variant.name + ': browser errors');
      assert.deepEqual(network, [], variant.name + ': unexpected network');
      assert.deepEqual(await page.evaluate(() => window.__previewForbidden), [], variant.name + ': forbidden API use');
      report.cases.push({ name: variant.name, width: variant.width, pages: inspected, unexpectedNetwork: network, errors });
    } finally { await context.close(); }
  }
  report.success = true;
} catch (error) {
  report.error = error.stack || String(error);
  process.exitCode = 1;
} finally {
  await browser?.close();
  if (server) await new Promise(resolve => server.close(resolve));
  if (reportDir) await fs.writeFile(path.join(reportDir, 'report.json'), JSON.stringify(report, null, 2) + '\n');
  console.log(JSON.stringify(report, null, 2));
}
