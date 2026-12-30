// SPDX-License-Identifier: AGPL-3.0-only
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { build } from 'esbuild';
import { BRAND_ICON_SVG } from '../packages/console/src/html.mjs';
import { ANTI_CLAUDE_OFFLINE_SCRIPT } from '../packages/shared/src/anti-claude-offline.mjs';

const repoRoot = fileURLToPath(new URL('../', import.meta.url));
const webRoot = 'packages/console/web/';
const consoleMain = path.join(repoRoot, webRoot, 'console/main.mjs');
const docsOrigin = 'https://docs.cbnv.me/loomward/';
const repository = 'https://github.com/CyberNova2333/loomward';
export const PREVIEW_CSP = "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-src 'none'; worker-src 'none'";
const licenses = ['LICENSE', 'LICENSE-ADDITIONAL_TERMS-zh-CN.md', 'LICENSE-ADDITIONAL_TERMS-en.md', 'ASSETS_LICENSES.md'];
const scriptInputs = ['console/main.mjs', 'shared/client.mjs', 'preview/client.mjs', 'preview/fixtures.mjs', 'preview/entry.mjs'].map(p => webRoot + p);
const cssInputs = ['console/console.css', 'console/overview.css', 'shared/theme.css', 'preview/style.css'].map(p => webRoot + p);
const htmlEscape = value => String(value).replaceAll('&', '&amp;').replaceAll('"', '&quot;').replaceAll('<', '&lt;').replaceAll('>', '&gt;');

function head(title) {
  return '<!doctype html>\n<html lang="zh-CN"><head><meta charset="utf-8">\n'
    + '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
    + '<meta http-equiv="Content-Security-Policy" content="' + htmlEscape(PREVIEW_CSP) + '">\n'
    + '<meta name="referrer" content="no-referrer"><title>' + htmlEscape(title) + '</title>\n'
    + '<script src="/anti-claude.js" data-anti-claude="1"></script>\n';
}
function renderIndex(sourceUrl, testBuild) {
  return head('LoomWard · 织盾 · 公开只读演示')
    + '<meta name="description" content="浏览 LoomWard 真实控制台的只读展示。所有记录均为示例数据，未连接任何设备。">\n'
    + '<link rel="icon" type="image/svg+xml" href="/brand-icon.svg">\n'
    + '<link rel="stylesheet" href="/console.css"><script defer src="/console.js"></script></head>\n'
    + '<body class="lw-preview"><aside id="public-preview-banner" class="lw-preview-banner" aria-label="公开演示边界">\n'
    + '<div class="lw-preview-banner-copy"><strong>公开只读演示 / 未连接设备</strong>'
    + '<p>全部为内置示例数据；写入、执行、服务、凭据和 MCP 连接均不可用。请勿输入真实凭据。'
    + (testBuild ? ' 本地测试构建，不能公开发布。' : '') + '</p></div>\n'
    + '<nav class="lw-preview-links" aria-label="项目链接">'
    + '<a href="' + docsOrigin + '" target="_blank" rel="noopener noreferrer">使用文档 ↗</a>'
    + '<a href="' + sourceUrl + '" target="_blank" rel="noopener noreferrer">完整源码 ↗</a>'
    + '<a href="/LICENSE" target="_blank" rel="noopener noreferrer">许可</a>'
    + '<a href="/ASSETS_LICENSES.md" target="_blank" rel="noopener noreferrer">署名与资产</a>'
    + '<a href="/demo-info.json" target="_blank" rel="noopener noreferrer">构建信息</a></nav></aside>\n'
    + '<div id="app" class="lw-root"><section class="lw-preview-start"><img src="/brand-icon.svg" alt="">'
    + '<h1>LoomWard · 织盾</h1><p role="status">正在打开本地只读示例…</p>'
    + '<noscript>此演示需要 JavaScript；<a href="' + docsOrigin + '">继续阅读使用文档</a>。</noscript>'
    + '</section></div></body></html>\n';
}
function redirectHtml(target) {
  const safe = htmlEscape(target);
  return head('LoomWard · 文档已迁移') + '<meta http-equiv="refresh" content="0; url=' + safe + '">'
    + '<link rel="canonical" href="' + safe + '"></head><body><h1>文档已迁至统一文档站</h1>'
    + '<p><a href="' + safe + '">继续阅读此页</a></p><p><a href="/">返回 LoomWard 只读演示</a></p></body></html>\n';
}
async function filesUnder(dir, prefix = '') {
  const result = [];
  for (const entry of await fs.readdir(dir, { withFileTypes: true })) {
    const name = prefix + entry.name;
    if (entry.isDirectory()) result.push(...await filesUnder(path.join(dir, entry.name), name + '/'));
    else { assert.ok(entry.isFile() && !entry.isSymbolicLink(), 'Only regular public assets are allowed: ' + name); result.push(name); }
  }
  return result.sort();
}
function verifyInputs(meta, expected) {
  assert.deepEqual(Object.keys(meta.inputs).sort(), [...expected].sort(), 'Unexpected source entered the public browser bundle');
}

export async function buildPublicPreview({ outDir, testBuild = false }) {
  assert.ok(outDir, '--out is required');
  const out = path.resolve(outDir);
  const relative = path.relative(repoRoot, out);
  assert.ok(relative.startsWith('..' + path.sep) && !repoRoot.startsWith(out + path.sep), 'Output must be outside the source repository');
  await assert.rejects(fs.stat(out), { code: 'ENOENT' }, 'Output already exists');
  const sourceCommit = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: repoRoot, encoding: 'utf8' }).trim();
  assert.match(sourceCommit, /^[0-9a-f]{40}$/);
  const dirty = execFileSync('git', ['status', '--porcelain', '--untracked-files=normal'], { cwd: repoRoot, encoding: 'utf8' }).trim();
  if (dirty && !testBuild) throw new Error('Public build requires a clean checkout. Use --test-build for local validation only.');
  const sourceUrl = testBuild ? repository : repository + '/tree/' + sourceCommit;
  await fs.mkdir(path.dirname(out), { recursive: true });
  const staging = await fs.mkdtemp(path.join(path.dirname(out), '.loomward-preview-'));
  const emitted = new Set();
  const emit = async (name, contents) => {
    assert.ok(!emitted.has(name), 'Duplicate public asset: ' + name);
    emitted.add(name);
    const file = path.join(staging, name);
    await fs.mkdir(path.dirname(file), { recursive: true });
    await fs.writeFile(file, contents);
  };
  try {
    const js = await build({
      absWorkingDir: repoRoot, entryPoints: [webRoot + 'preview/entry.mjs'],
      outfile: path.join(staging, 'console.js'), bundle: true, format: 'iife', platform: 'browser',
      target: 'es2022', minify: false, legalComments: 'none', metafile: true,
      banner: { js: '// LoomWard public read-only preview. AGPL-3.0-only; see LICENSE and additional terms. Source: ' + sourceUrl },
      plugins: [{ name: 'public-preview-transport-only', setup(builder) {
        builder.onResolve({ filter: /^\.\.\/shared\/client\.mjs$/ }, args =>
          args.importer === consoleMain ? { path: path.join(repoRoot, webRoot, 'preview/client.mjs') } : null);
      } }],
    });
    verifyInputs(js.metafile, scriptInputs);
    const css = await build({
      absWorkingDir: repoRoot, entryPoints: [webRoot + 'preview/style.css'],
      outfile: path.join(staging, 'console.css'), bundle: true, minify: true, metafile: true,
      banner: { css: '/* LoomWard · AGPL-3.0-only. See LICENSE and additional terms. */' },
    });
    verifyInputs(css.metafile, cssInputs);
    emitted.add('console.js'); emitted.add('console.css');
    const bundled = await fs.readFile(path.join(staging, 'console.js'), 'utf8');
    assert.doesNotMatch(bundled, /\bfetch\s*\(|new\s+(?:WebSocket|EventSource)\s*\(/, 'Public bundle must not contain a network transport');
    await emit('index.html', renderIndex(sourceUrl, testBuild));
    await emit('anti-claude.js', ANTI_CLAUDE_OFFLINE_SCRIPT);
    await emit('brand-icon.svg', BRAND_ICON_SVG);
    await emit('CNAME', 'loomward.cbnv.me\n');
    await emit('.nojekyll', '');
    await emit('robots.txt', 'User-agent: ClaudeBot\nDisallow: /\n\nUser-agent: Claude-SearchBot\nDisallow: /\n\nUser-agent: Claude-User\nDisallow: /\n\nUser-agent: Claude-Web\nDisallow: /\n\nUser-agent: anthropic-ai\nDisallow: /\n\nUser-agent: *\nAllow: /\n');
    for (const license of licenses) {
      assert.ok((await fs.lstat(path.join(repoRoot, license))).isFile(), 'License must be a regular source file');
      await emit(license, await fs.readFile(path.join(repoRoot, license)));
    }
    // Preserve the documented legacy entry points, in both clean-URL and .html forms.
    for (const locale of ['', 'en/']) {
      for (const page of ['docs/', 'docs/architecture', 'docs/code-map', 'docs/configuration', 'docs/contracts', 'docs/faq', 'docs/walkthrough', 'docs/public-preview', 'api-reference/']) {
        const legacy = locale + page;
        const redirect = redirectHtml(docsOrigin + legacy);
        if (legacy.endsWith('/')) await emit(legacy + 'index.html', redirect);
        else { await emit(legacy + '/index.html', redirect); await emit(legacy + '.html', redirect); }
      }
    }
    await emit('en/index.html', redirectHtml(docsOrigin + 'en/'));
    await emit('diagrams/worker-architecture.html', redirectHtml(docsOrigin + 'diagrams/worker-architecture.html'));
    await emit('404.html', head('LoomWard · 页面不存在') + '</head><body><h1>此地址没有公开页面</h1>'
      + '<p><a href="/">打开只读演示</a> · <a href="' + docsOrigin + '">查找使用文档</a></p></body></html>\n');
    const assets = {};
    for (const name of [...emitted].sort()) {
      const bytes = await fs.readFile(path.join(staging, name));
      assets[name] = { bytes: bytes.length, sha256: createHash('sha256').update(bytes).digest('hex') };
    }
    await emit('demo-info.json', JSON.stringify({
      schemaVersion: 1, mode: 'readonly-console', testBuild: Boolean(testBuild),
      sourceCommit: testBuild ? null : sourceCommit, baseCommit: testBuild ? sourceCommit : undefined,
      sourceUrl, docsUrl: docsOrigin, builtAt: new Date().toISOString(),
      connectedDevices: 0, exampleData: true, networkTransport: false,
      license: 'AGPL-3.0-only', additionalTerms: licenses.filter(name => name.startsWith('LICENSE-')),
      assets,
    }, null, 2) + '\n');
    assert.deepEqual(await filesUnder(staging), [...emitted].sort(), 'Unexpected file in publish output');
    await fs.rename(staging, out);
    return { outDir: out, fileCount: emitted.size, sourceCommit: testBuild ? null : sourceCommit, testBuild };
  } catch (error) {
    await fs.rm(staging, { recursive: true, force: true });
    throw error;
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2);
  let outDir, testBuild = false;
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--out' && args[i + 1]) outDir = args[++i];
    else if (args[i] === '--test-build') testBuild = true;
    else throw new Error('Unknown argument: ' + args[i]);
  }
  console.log(JSON.stringify(await buildPublicPreview({ outDir, testBuild })));
}
