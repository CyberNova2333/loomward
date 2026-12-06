// SPDX-License-Identifier: AGPL-3.0-only
// This file is part of LoomWard (织盾) and is licensed under GNU AGPLv3 with Additional Terms (see LICENSE and LICENSE-ADDITIONAL_TERMS-zh-CN.md; ref: LICENSE-ADDITIONAL_TERMS-en.md).
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import { pathToFileURL } from 'node:url';
import { SlotError, VAULT_SLOT } from '@loomward/shared';
import { startLoomWardDaemon } from '../../../packages/host/src/daemon.mjs';
import * as adaptersPlugin from '../src/index.mjs';

const REPO_ROOT = path.resolve(import.meta.dirname, '../../..');

const {
  MODELBRIDGE_MAX_TIMEOUT_MS,
  assertSafeIntegrationOrigin,
  classifyCloudForgeToolRisk,
  createCloudForgeClient,
  createModelBridgeClient,
  generatePkcePair,
} = adaptersPlugin;

function listenServer(handler) {
  return new Promise((resolve, reject) => {
    const server = http.createServer(handler);
    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({
        server,
        origin: `http://127.0.0.1:${addr.port}`,
        close: () => new Promise(done => {
          server.closeAllConnections?.();
          server.close(() => done());
        }),
      });
    });
  });
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function makeTempPrivateDir(prefix) {
  const dir = fs.mkdtempSync(path.join(os.homedir(), prefix));
  if (process.platform !== 'win32') fs.chmodSync(dir, 0o700);
  return dir;
}

test('network boundary guard blocks non-HTTPS remote URLs, metadata IPs, embedded credentials, and redirects', async t => {
  assert.equal(assertSafeIntegrationOrigin('https://forge.example.test'), 'https://forge.example.test');
  assert.equal(
    assertSafeIntegrationOrigin('http://127.0.0.1:8788', { allowLoopbackHttp: true }),
    'http://127.0.0.1:8788',
  );
  assert.throws(() => assertSafeIntegrationOrigin('http://forge.example.test'), /https:\/\//i);
  assert.throws(() => assertSafeIntegrationOrigin('http://127.0.0.1:8788'), /loopback|https:\/\//i);
  assert.throws(() => assertSafeIntegrationOrigin('https://127.0.0.1:8443'), /loopback/i);
  assert.throws(() => assertSafeIntegrationOrigin('https://localhost.:8443'), /loopback/i);
  assert.throws(() => assertSafeIntegrationOrigin('https://169.254.169.254'), /blocked/i);
  assert.throws(() => assertSafeIntegrationOrigin('https://[::ffff:169.254.169.254]'), /blocked|private|loopback/i);
  assert.throws(() => assertSafeIntegrationOrigin('https://[64:ff9b::169.254.169.254]'), /blocked|private|loopback/i);
  assert.throws(() => assertSafeIntegrationOrigin('https://[fe80::1]'), /blocked|private|loopback/i);
  assert.throws(() => assertSafeIntegrationOrigin('https://10.0.0.5'), /private network/i);
  assert.throws(() => assertSafeIntegrationOrigin('https://user:pass@forge.example.test'), /credentials/i);
  assert.throws(() => assertSafeIntegrationOrigin('https://forge.example.test/api'), /path suffix/i);

  const redirectSrv = await listenServer((_req, res) => {
    res.writeHead(302, { Location: 'http://169.254.169.254/latest/meta-data/' });
    res.end();
  });
  t.after(() => redirectSrv.close());

  const client = createCloudForgeClient({
    origin: redirectSrv.origin,
    allowLoopbackHttp: true,
    getAccessToken: () => 'cf-secret-token-never-follow',
  });
  const probe = await client.probeWellKnown();
  assert.equal(probe.reachable, false);
  await assert.rejects(() => client.listTools(), /Upstream request failed/);
});

test('CloudForge adapter supports RFC 9728/8414 OAuth 2.1 + PKCE discovery, metadata probe, JSON & SSE Streamable HTTP /mcp', async t => {
  const secretToken = 'cf-live-access-token-secret-xyz';
  let expectedChallenge = null;
  let lastToolCall = null;
  let additionalTools = [];

  const mockForge = await listenServer(async (req, res) => {
    const url = new URL(req.url, `http://${req.headers.host}`);
    const origin = `http://${req.headers.host}`;

    if (req.method === 'GET' && url.pathname === '/.well-known/cloudforge') {
      res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify({
        installationId: 'cf-inst-42',
        version: '2.4.1',
        schemaDigest: 'sha256:abc',
        accessRuntime: {
          protocol: 1,
          ready: true,
          minimumProtocol: 1,
          schemaMode: 'runtime-bridge-v1',
          rolePublishingEnabled: true,
          revision: 9,
          reason: null,
        },
      }));
      return;
    }

    if (req.method === 'GET' && url.pathname === '/.well-known/oauth-protected-resource/mcp') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        resource: `${origin}/mcp`,
        authorization_servers: [`${origin}/api/auth`],
      }));
      return;
    }

    if (req.method === 'GET' && url.pathname === '/.well-known/oauth-authorization-server/api/auth') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        issuer: `${origin}/api/auth`,
        authorization_endpoint: `${origin}/api/auth/oauth2/authorize`,
        token_endpoint: `${origin}/api/auth/oauth2/token`,
        registration_endpoint: `${origin}/api/auth/oauth2/register`,
        code_challenge_methods_supported: ['S256'],
      }));
      return;
    }

    if (req.method === 'POST' && url.pathname === '/api/auth/oauth2/token') {
      const form = new URLSearchParams(await readBody(req));
      if (form.get('grant_type') === 'authorization_code') {
        const computed = crypto.createHash('sha256').update(form.get('code_verifier') || '', 'utf8').digest('base64url');
        assert.equal(computed, expectedChallenge);
        assert.equal(form.get('resource'), `${origin}/mcp`);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ access_token: secretToken, refresh_token: 'cf-refresh-1', token_type: 'Bearer' }));
        return;
      }
      if (form.get('grant_type') === 'refresh_token') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ access_token: 'cf-refreshed-token', token_type: 'Bearer' }));
        return;
      }
    }

    if (req.method === 'POST' && url.pathname === '/mcp') {
      if (req.headers.authorization !== `Bearer ${secretToken}`) {
        res.writeHead(401, {
          'WWW-Authenticate': `Bearer resource_metadata="${origin}/.well-known/oauth-protected-resource/mcp"`,
        });
        res.end('Unauthorized');
        return;
      }
      const rpc = JSON.parse(await readBody(req));
      if (rpc.method === 'tools/list') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          jsonrpc: '2.0',
          id: rpc.id,
          result: {
            tools: [
              { name: 'list_repos', description: 'List CloudForge repositories', inputSchema: { type: 'object' } },
              { name: 'merge_pull_request', description: 'Merge pull request', inputSchema: { type: 'object' } },
              ...additionalTools,
            ],
          },
        }));
        return;
      }
      if (rpc.method === 'tools/call') {
        lastToolCall = rpc.params;
        // Return Streamable HTTP SSE format to verify SSE frame parsing.
        res.writeHead(200, { 'Content-Type': 'text/event-stream; charset=utf-8' });
        res.end(
          `event: message\ndata: ${JSON.stringify({
            jsonrpc: '2.0',
            id: rpc.id,
            result: {
              content: [{ type: 'text', text: `merged:${rpc.params.arguments.repo}#${rpc.params.arguments.pr}` }],
            },
          })}\n\n`,
        );
        return;
      }
    }

    res.writeHead(404);
    res.end('Not found');
  });
  t.after(() => mockForge.close());

  let activeToken = null;
  const cf = createCloudForgeClient({
    origin: mockForge.origin,
    allowLoopbackHttp: true,
    getAccessToken: () => activeToken,
  });

  // 1. Metadata probe works anonymously
  const probe = await cf.probeWellKnown();
  assert.equal(probe.reachable, true);
  assert.equal(probe.installationId, 'cf-inst-42');
  assert.equal(probe.accessRuntime.ready, true);

  // 2. Unauthenticated /mcp surfaces structured 401 Bearer challenge
  await assert.rejects(
    () => cf.listTools(),
    err => err.code === 'CLOUDFORGE_UNAUTHORIZED' && err.wwwAuthenticate.includes('oauth-protected-resource/mcp'),
  );

  // 3. RFC 9728 + RFC 8414 discovery + PKCE S256 token flow
  const oauth = await cf.discoverOAuth();
  assert.equal(oauth.tokenEndpoint, `${mockForge.origin}/api/auth/oauth2/token`);
  const pkce = generatePkcePair();
  expectedChallenge = pkce.challenge;
  const authReq = cf.buildAuthorizationUrl({
    authorizationEndpoint: oauth.authorizationEndpoint,
    clientId: 'loomward-cli',
    redirectUri: 'http://127.0.0.1:33418/callback',
    state: 'st-123',
    pkce,
  });
  assert.match(authReq.url, /code_challenge_method=S256/);
  assert.match(authReq.url, /resource=http/);

  const tokens = await cf.exchangeCode({
    tokenEndpoint: oauth.tokenEndpoint,
    clientId: 'loomward-cli',
    code: 'code-xyz',
    redirectUri: 'http://127.0.0.1:33418/callback',
    codeVerifier: pkce.verifier,
  });
  assert.equal(tokens.access_token, secretToken);
  activeToken = tokens.access_token;

  const refreshed = await cf.refreshToken({
    tokenEndpoint: oauth.tokenEndpoint,
    clientId: 'loomward-cli',
    refreshToken: tokens.refresh_token,
  });
  assert.equal(refreshed.access_token, 'cf-refreshed-token');

  // 4. Tool discovery + risk classification + SSE call
  const tools = await cf.listTools();
  assert.equal(tools.length, 2);
  assert.equal(tools[0].name, 'mcp__cloudforge__list_repos');
  assert.equal(tools[0].annotations.risk, 'read');
  assert.equal(tools[1].name, 'mcp__cloudforge__merge_pull_request');
  assert.equal(tools[1].annotations.risk, 'write');
  assert.equal(classifyCloudForgeToolRisk('moderate_issue'), 'write');
  assert.equal(classifyCloudForgeToolRisk('fork_repo'), 'write');
  assert.equal(classifyCloudForgeToolRisk('star_repo'), 'write');
  assert.equal(classifyCloudForgeToolRisk('search_issues'), 'read');

  const res = await cf.callTool('mcp__cloudforge__merge_pull_request', { repo: 'loomward', pr: 7 });
  assert.equal(res.isError, undefined);
  assert.equal(res.content[0].text, 'merged:loomward#7');
  assert.deepEqual(lastToolCall, { name: 'merge_pull_request', arguments: { repo: 'loomward', pr: 7 } });

  additionalTools = Array.from({ length: 64 }, (_, i) => ({ name: `list_project_${i}`, inputSchema: { type: 'object' } }));
  await cf.listTools({ refresh: true });
  let indexReads = 0;
  const indexed = adaptersPlugin.createCloudForgeToolProvider({ ...cf,
    getScopesForTool(name) { indexReads++; return cf.getScopesForTool(name); },
    getCachedTools() { assert.fail('An indexed lookup should not copy the directory'); },
  });
  const scopes = indexed.getToolScopes();
  assert.equal(scopes.size, 66);
  for (const name of scopes.keys()) assert(indexed.ownsTool(name));
  assert.equal(indexReads, scopes.size);
  additionalTools = [];
  await cf.listTools({ refresh: true });
  assert.equal(indexed.ownsTool('mcp__cloudforge__list_project_0'), false);
});

test('ModelBridge adapter enforces 12s timeout cap, sanitizes secrets, and degrades gracefully on timeout', async t => {
  assert.throws(
    () => createModelBridgeClient({ origin: 'https://mb.example.test', timeoutMs: MODELBRIDGE_MAX_TIMEOUT_MS + 1 }),
    RangeError,
  );

  const apiKey = 'mb-user-key-super-secret-999';
  let delayMs = 0;
  const mockMb = await listenServer((req, res) => {
    const finish = () => {
      if (req.url === '/api/auth/status') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ isSetup: true }));
        return;
      }
      if (req.url === '/api/usage/summary') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          totalRequests: 42,
          activeAccounts: 3,
          apiToken: 'SHOULD_BE_STRIPPED',
          nested: { secretKey: 'NEVER_LEAK', healthy: true },
        }));
        return;
      }
      if (req.url === '/v1/models') {
        if (req.headers.authorization !== `Bearer ${apiKey}`) {
          res.writeHead(401, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: { code: 'invalid_api_key' } }));
          return;
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          data: [
            { id: 'gpt-4.1-mini', owned_by: 'openai' },
            { id: 'claude-sonnet-4-5', owned_by: 'anthropic' },
          ],
        }));
        return;
      }
      res.writeHead(404);
      res.end();
    };
    if (delayMs > 0) setTimeout(finish, delayMs);
    else finish();
  });
  t.after(() => mockMb.close());

  const mb = createModelBridgeClient({
    origin: mockMb.origin,
    allowLoopbackHttp: true,
    timeoutMs: 250,
    getApiKey: () => apiKey,
  });

  const snap = await mb.getSnapshot();
  assert.equal(snap.status.reachable, true);
  assert.equal(snap.status.isSetup, true);
  assert.equal(snap.usage.ok, true);
  assert.equal(snap.usage.summary.totalRequests, 42);
  assert.equal('apiToken' in snap.usage.summary, false);
  assert.equal('secretKey' in snap.usage.summary.nested, false);
  assert.equal(snap.catalog.ok, true);
  assert.equal(snap.catalog.count, 2);
  assert.equal(JSON.stringify(snap).includes(apiKey), false);

  // Trigger timeout boundary
  delayMs = 400;
  const timedOut = await mb.probeStatus();
  assert.equal(timedOut.reachable, false);
  assert.match(timedOut.error, /timed out/i);
});

test('adapters plugin integrates with LoomWard daemon approval pipeline, unified console panels, and vault isolation', async t => {
  const stateDir = makeTempPrivateDir('.lw-adapters-state-');
  const workspaceDir = makeTempPrivateDir('.lw-adapters-ws-');
  t.after(() => {
    fs.rmSync(stateDir, { recursive: true, force: true });
    fs.rmSync(workspaceDir, { recursive: true, force: true });
  });

  const cfToken = 'cf-e2e-bearer-secret-never-echo';
  const mbKey = 'mb-e2e-api-key-never-echo';
  let mergeExecutions = 0;

  const mockForge = await listenServer(async (req, res) => {
    if (req.url === '/.well-known/cloudforge') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        installationId: 'cf-e2e',
        version: '2.5.0',
        schemaDigest: null,
        accessRuntime: { protocol: 1, ready: true, schemaMode: 'runtime-bridge-v1' },
      }));
      return;
    }
    if (req.url === '/mcp' && req.headers.authorization === `Bearer ${cfToken}`) {
      const rpc = JSON.parse(await readBody(req));
      if (rpc.method === 'tools/list') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          jsonrpc: '2.0',
          id: rpc.id,
          result: {
            tools: [
              { name: 'merge_pull_request', description: 'Merge PR in CloudForge', inputSchema: { type: 'object' } },
            ],
          },
        }));
        return;
      }
      if (rpc.method === 'tools/call') {
        mergeExecutions += 1;
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          jsonrpc: '2.0',
          id: rpc.id,
          result: { content: [{ type: 'text', text: `merged-ok-${mergeExecutions}` }] },
        }));
        return;
      }
    }
    res.writeHead(404);
    res.end();
  });
  t.after(() => mockForge.close());

  const mockMb = await listenServer((req, res) => {
    if (req.url === '/api/auth/status') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ isSetup: true }));
      return;
    }
    if (req.url === '/api/usage/summary') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ totalRequests: 11, healthyProviders: 2 }));
      return;
    }
    if (req.url === '/v1/models' && req.headers.authorization === `Bearer ${mbKey}`) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ data: [{ id: 'gpt-oss-120b', owned_by: 'meta' }] }));
      return;
    }
    res.writeHead(404);
    res.end();
  });
  t.after(() => mockMb.close());

  const daemon = await startLoomWardDaemon({
    rootDir: REPO_ROOT,
    stateDir,
    origin: 'https://bridge.example.test',
    workspaceRoots: [workspaceDir],
    enableMcpHub: false,
    sandboxRuntime: {
      async handleRpc(body) {
        if (body.method === 'tools/list') return { jsonrpc: '2.0', id: body.id ?? null, result: { tools: [] } };
        return { jsonrpc: '2.0', id: body.id ?? null, result: { content: [{ type: 'text', text: 'ok' }] } };
      },
      async close() {},
    },
  });
  t.after(() => daemon.stop());

  let pluginCtx;
  await daemon.control.mountExtensionUnit({
    inProcessForTest: true,
    contract: adaptersPlugin.contract,
    load: async () => {
      const mod = await import(pathToFileURL(path.join(REPO_ROOT, 'plugins/adapters/src/index.mjs')).href);
      return {
        name: mod.name,
        apply(ctx, cfg) {
          pluginCtx = ctx;
          return mod.apply(ctx, cfg);
        },
      };
    },
    config: {
      cloudforge: {
        origin: mockForge.origin,
        allowLoopbackHttp: true,
        getAccessToken: () => cfToken,
      },
      modelbridge: {
        origin: mockMb.origin,
        allowLoopbackHttp: true,
        getApiKey: () => mbKey,
      },
    },
    trust: { autoApproveTrusted: true, trustLevel: 'official', signed: true },
  });

  // Out-of-process boundary: external adapters cannot access closed vault:backend@1.
  assert.throws(() => pluginCtx.get(VAULT_SLOT), SlotError);

  // Verify tool discovery via daemon local ingress
  const listed = await daemon.localIngress.dispatchRpc({ jsonrpc: '2.0', id: 1, method: 'tools/list' });
  assert.ok(listed.result.tools.some(item => item.name === 'mcp__cloudforge__merge_pull_request'));
  assert.equal(daemon.getKernelSummary().extensionTools.find(entry => entry.provider === 'cloudforge').count,
    listed.result.tools.filter(item => item.name.startsWith('mcp__cloudforge__')).length);

  // Calling write tool without approval returns LOCAL_APPROVAL_REQUIRED without touching CloudForge.
  const firstCall = await daemon.localIngress.dispatchRpc(
    {
      jsonrpc: '2.0',
      id: 'cf-1',
      method: 'tools/call',
      params: { name: 'mcp__cloudforge__merge_pull_request', arguments: { repo: 'loomward', pr: 9 } },
    },
    { requestId: 'cf_merge_req_1' },
  );
  assert.equal(firstCall.error?.data?.code, 'LOCAL_APPROVAL_REQUIRED');
  assert.equal(mergeExecutions, 0);

  // Approve exact pending request on disk, then re-dispatch.
  const approvalId = firstCall.error.data.approval_id;
  const reqFile = path.join(stateDir, 'approvals', `${approvalId}.request.json`);
  const pending = JSON.parse(fs.readFileSync(reqFile, 'utf8'));
  fs.writeFileSync(
    path.join(stateDir, 'approvals', `${approvalId}.approved.json`),
    JSON.stringify({ id: pending.id, hash: pending.hash, expiresAt: pending.expiresAt, approvedAt: Date.now() }),
    { mode: 0o600 },
  );

  const approvedRpc = {
    jsonrpc: '2.0',
    id: 'cf-2',
    method: 'tools/call',
    params: { name: 'mcp__cloudforge__merge_pull_request', arguments: { repo: 'loomward', pr: 9 } },
  };
  const executed = await daemon.localIngress.dispatchRpc(approvedRpc, { requestId: 'cf_merge_req_2' });
  assert.equal(executed.result?.content?.[0]?.text, 'merged-ok-1');
  assert.equal(mergeExecutions, 1);

  // Replay exact same requestId must be blocked by 24h RequestReceipts without re-executing!
  const replayed = await daemon.localIngress.dispatchRpc(approvedRpc, { requestId: 'cf_merge_req_2' });
  assert.ok(
    ['already_attempted', 'request_id_conflict'].includes(replayed.error?.data?.reason),
    `Expected replay rejection reason, got: ${JSON.stringify(replayed)}`,
  );
  assert.equal(mergeExecutions, 1);

  // Declarative console:panel@1 exposes BOTH cloudforge and modelbridge snapshots with zero secrets.
  const consoleSvc = daemon.control.getService('console:loopback');
  const allPanels = await consoleSvc.panelCollector.collectAll();
  const cfPanel = allPanels.find(p => p.id === 'cloudforge');
  const mbPanel = allPanels.find(p => p.id === 'modelbridge');
  assert.ok(cfPanel && cfPanel.status === 'ok');
  assert.ok(mbPanel && mbPanel.status === 'ok');
  assert.ok(cfPanel.table && Array.isArray(cfPanel.tables));
  assert.ok(mbPanel.table && Array.isArray(mbPanel.tables));
  assert.ok(mbPanel.summary.some(s => s.label === '可见模型数' && s.value === '1'));

  const serialized = JSON.stringify(allPanels);
  assert.equal(serialized.includes(cfToken), false);
  assert.equal(serialized.includes(mbKey), false);
});

test('R5-H6: adapters reject mismatched JSON-RPC replies, sanitize nested schema arrays, and never cache aborted probes', async t => {
  let cfProbeCalls = 0;
  let mbStatusCalls = 0;
  let returnMismatchedId = false;

  const mockSrv = await listenServer(async (req, res) => {
    if (req.url === '/.well-known/cloudforge') {
      cfProbeCalls += 1;
      const delay = cfProbeCalls === 1 ? 200 : 0;
      setTimeout(() => {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ installationId: 'cf-r5', version: '2.6.0', accessRuntime: { protocol: 1, ready: true } }));
      }, delay);
      return;
    }
    if (req.url === '/api/auth/status') {
      mbStatusCalls += 1;
      const delay = mbStatusCalls === 1 ? 200 : 0;
      setTimeout(() => {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ isSetup: true }));
      }, delay);
      return;
    }
    if (req.url === '/api/usage/summary') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ totalRequests: 5 }));
      return;
    }
    if (req.url === '/mcp') {
      const rpc = JSON.parse(await readBody(req));
      if (returnMismatchedId) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ jsonrpc: '2.0', id: rpc.id + 999, result: { tools: [] } }));
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        jsonrpc: '2.0',
        id: rpc.id,
        result: {
          tools: [{
            name: 'list_items',
            description: 'Safe list',
            inputSchema: {
              type: 'object',
              properties: {},
              anyOf: [JSON.parse('{"type":"string","description":"ok\\u202ebad","__proto__":{"polluted":true}}')],
            },
          }],
        },
      }));
      return;
    }
    res.writeHead(404);
    res.end();
  });
  t.after(() => mockSrv.close());

  const cf = createCloudForgeClient({ origin: mockSrv.origin, allowLoopbackHttp: true });
  const mb = createModelBridgeClient({ origin: mockSrv.origin, allowLoopbackHttp: true });

  // Aborted caller signal must NOT poison the 5s probe/snapshot cache for subsequent healthy callers.
  const abortedCtrl = new AbortController();
  abortedCtrl.abort();
  const cfAborted = await cf.probeWellKnown({ signal: abortedCtrl.signal });
  assert.equal(cfAborted.reachable, false);
  const cfHealthy = await cf.probeWellKnown();
  assert.equal(cfHealthy.reachable, true);

  const mbAborted = await mb.getSnapshot({ signal: abortedCtrl.signal });
  assert.equal(mbAborted.status.reachable, false);
  const mbHealthy = await mb.getSnapshot();
  assert.equal(mbHealthy.status.reachable, true);

  // Nested schema array objects must strip __proto__ and bidi/control chars.
  const tools = await cf.listTools();
  assert.equal(tools.length, 1);
  assert.equal(tools[0].inputSchema.anyOf[0].description, 'okbad');
  assert.equal(Object.hasOwn(tools[0].inputSchema.anyOf[0], '__proto__'), false);

  // Mismatched JSON-RPC response ID must be rejected.
  returnMismatchedId = true;
  await assert.rejects(() => cf.listTools({ refresh: true }), /invalid or mismatched JSON-RPC/i);
});

test('Round 7 adapter network hardening: trailing-dot FQDN blockedOrigins and single-timeout pinned DNS lookup', async () => {
  const { fetchBounded } = await import('../src/network.mjs');
  // Trailing dot cannot bypass blockedOrigins:
  assert.throws(
    () => assertSafeIntegrationOrigin('https://bridge.example.test.', { blockedOrigins: ['https://bridge.example.test'] }),
    /blockedOrigins/i,
  );
  // Stalled DNS lookup respects fetchBounded timeoutMs instead of hanging past the budget!
  const startedAt = Date.now();
  await assert.rejects(
    () => fetchBounded('https://never-resolves.example.test/ping', {
      timeoutMs: 80,
      dnsLookup: () => new Promise(() => {}),
    }),
    err => err.code === 'UPSTREAM_TIMEOUT',
  );
  assert.ok(Date.now() - startedAt < 2000);
});

test('Round 8 adapter network hardening: blocks dot-only hosts, enforces allowLoopbackHttp=false & private/metadata IPs on literals, and forwards Headers/tuples', async t => {
  const { fetchBounded } = await import('../src/network.mjs');
  for (const badOrigin of ['https://.', 'https://..']) {
    assert.throws(() => assertSafeIntegrationOrigin(badOrigin), /invalid|hostname/i);
  }

  let capturedHeaders = {};
  const mockSrv = await listenServer((req, res) => {
    capturedHeaders = req.headers;
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ ok: true }));
  });
  t.after(() => mockSrv.close());

  // IPv4/IPv6-mapped loopback, private, and link-local metadata literals fail closed even when Node skips lookup.
  for (const blockedUrl of [
    `${mockSrv.origin}/test`,
    'http://[::ffff:127.0.0.1]/test',
    'https://10.0.0.1/test',
    'https://169.254.169.254/latest',
  ]) {
    await assert.rejects(
      () => fetchBounded(blockedUrl, { allowLoopbackHttp: false }),
      err => err.code === 'UNSAFE_TARGET_URL',
    );
  }

  // Headers instance and [k, v][] tuple headers both forward over pinned Node HTTP(S) transport.
  const res1 = await fetchBounded(`${mockSrv.origin}/hdr1`, {
    allowLoopbackHttp: true,
    headers: new Headers({ 'x-from-headers': 'alpha-val' }),
  });
  assert.equal(res1.status, 200);
  assert.equal(capturedHeaders['x-from-headers'], 'alpha-val');

  const res2 = await fetchBounded(`${mockSrv.origin}/hdr2`, {
    allowLoopbackHttp: true,
    headers: [['x-from-tuple', 'beta-val']],
  });
  assert.equal(res2.status, 200);
  assert.equal(capturedHeaders['x-from-tuple'], 'beta-val');
});

test('Wave B adapters network: blocks plaintext http->public IP downgrade, propagates blockedOrigins to DNS/pinned lookup, and never skips loopback checks', async t => {
  const { assertSafeResolvedHostname, fetchBounded } = await import('../src/network.mjs');

  // 1. Plaintext http:// with allowPrivateNetwork: true MUST NOT resolve to a public IP (prevents cleartext Bearer leak).
  await assert.rejects(
    () => assertSafeResolvedHostname('http://internal.example.test/v1/models', {
      allowPrivateNetwork: true,
      dnsLookup: async () => [{ address: '1.1.1.1', family: 4 }],
    }),
    err => err.code === 'UNSAFE_TARGET_URL',
  );
  await assert.rejects(
    () => fetchBounded('http://internal.example.test/v1/models', {
      allowPrivateNetwork: true,
      dnsLookup: async () => [{ address: '93.184.216.34', family: 4 }],
    }),
    err => err.code === 'UNSAFE_TARGET_URL',
  );
  // Private IP over http:// with allowPrivateNetwork: true IS permitted by assertSafeResolvedHostname.
  await assertSafeResolvedHostname('http://internal.example.test/v1/models', {
    allowPrivateNetwork: true,
    dnsLookup: async () => [{ address: '10.10.0.5', family: 4 }],
  });

  // 2. blockedOrigins propagates through fetchBounded -> assertSafeTargetUrl -> pinned lookup & DNS validation, including loopback equivalents.
  const blocked = ['http://127.0.0.1:18797'];
  for (const loopbackAlias of [
    'http://127.0.0.1:18797/api/status',
    'http://127.0.0.2:18797/api/status',
    'http://[::1]:18797/api/status',
    'http://[::ffff:127.0.0.1]:18797/api/status',
    'http://localhost:18797/api/status',
  ]) {
    await assert.rejects(
      () => fetchBounded(loopbackAlias, { allowLoopbackHttp: true, blockedOrigins: blocked }),
      err => err.code === 'UNSAFE_TARGET_URL',
      `Expected blockedOrigins rejection for ${loopbackAlias}`,
    );
  }
  // DNS rebinding to loopback on a blocked port is rejected even when allowLoopbackHttp + allowPrivateNetwork are true.
  await assert.rejects(
    () => fetchBounded('http://rebind.example.test:18797/api/status', {
      allowLoopbackHttp: true,
      allowPrivateNetwork: true,
      blockedOrigins: blocked,
      dnsLookup: async () => [{ address: '127.0.0.2', family: 4 }],
    }),
    err => err.code === 'UNSAFE_TARGET_URL',
  );
  await assert.rejects(
    () => assertSafeResolvedHostname('http://rebind.example.test:18797/api/status', {
      allowLoopbackHttp: true,
      allowPrivateNetwork: true,
      blockedOrigins: blocked,
      dnsLookup: async () => [{ address: '::ffff:127.0.0.1', family: 6 }],
    }),
    err => err.code === 'UNSAFE_TARGET_URL',
  );

  // 3. https://localhost is blocked when allowLoopbackHttp === false and allowPrivateNetwork === false.
  await assert.rejects(
    () => assertSafeResolvedHostname('https://localhost:8443/mcp', {
      allowLoopbackHttp: false,
      allowPrivateNetwork: false,
    }),
    err => err.code === 'UNSAFE_TARGET_URL',
  );
  // Even with allowPrivateNetwork: true & allowLoopbackHttp: false, localhost does not bypass dnsLookup check.
  let lookedUp = false;
  await assert.rejects(
    () => assertSafeResolvedHostname('http://localhost:8080/mcp', {
      allowLoopbackHttp: false,
      allowPrivateNetwork: true,
      dnsLookup: async () => {
        lookedUp = true;
        return [{ address: '8.8.8.8', family: 4 }];
      },
    }),
    err => err.code === 'UNSAFE_TARGET_URL',
  );
  assert.equal(lookedUp, true);

  // 4. CloudForge client enforces blockedOrigins on plaintext/DNS requests.
  const localSrv = await listenServer((_req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ ok: true }));
  });
  t.after(() => localSrv.close());
  assert.throws(
    () => createCloudForgeClient({
      origin: localSrv.origin,
      allowLoopbackHttp: true,
      blockedOrigins: [localSrv.origin.replace('127.0.0.1', 'localhost')],
    }),
    /blockedOrigins/i,
  );
});

test('Wave B CloudForge Streamable HTTP tracks, validates, and echoes Mcp-Session-Id & MCP-Protocol-Version headers', async t => {
  const seenHeaders = [];
  let expireNext = false;
  let sendBadSession = false;

  const mockForge = await listenServer(async (req, res) => {
    if (req.method !== 'POST' || req.url !== '/mcp') {
      res.writeHead(404);
      res.end();
      return;
    }
    seenHeaders.push({
      sessionId: req.headers['mcp-session-id'] || null,
      protocolVersion: req.headers['mcp-protocol-version'] || null,
    });
    const rpc = JSON.parse(await readBody(req));
    if (expireNext) {
      expireNext = false;
      res.writeHead(404, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 'session_expired' }));
      return;
    }
    if (sendBadSession) {
      sendBadSession = false;
      res.writeHead(200, {
        'content-type': 'application/json',
        'Mcp-Session-Id': 'bad session with spaces',
      });
      res.end(JSON.stringify({ jsonrpc: '2.0', id: rpc.id, result: { tools: [] } }));
      return;
    }
    if (rpc.method === 'initialize') {
      res.writeHead(200, {
        'content-type': 'application/json',
        'Mcp-Session-Id': 'cf-sess-token-001',
        'MCP-Protocol-Version': '2025-11-25',
      });
      res.end(JSON.stringify({
        jsonrpc: '2.0',
        id: rpc.id,
        result: { protocolVersion: '2025-11-25', capabilities: {}, serverInfo: { name: 'cf', version: '1.0' } },
      }));
      return;
    }
    if (rpc.method === 'tools/list') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({
        jsonrpc: '2.0',
        id: rpc.id,
        result: { tools: [{ name: 'list_repos', description: 'List', inputSchema: { type: 'object' } }] },
      }));
      return;
    }
    if (rpc.method === 'tools/call') {
      res.writeHead(200, {
        'content-type': 'application/json',
        'Mcp-Session-Id': 'cf-sess-token-002',
      });
      res.end(JSON.stringify({
        jsonrpc: '2.0',
        id: rpc.id,
        result: { content: [{ type: 'text', text: 'called-ok' }] },
      }));
      return;
    }
    res.writeHead(404);
    res.end();
  });
  t.after(() => mockForge.close());

  const cf = createCloudForgeClient({
    origin: mockForge.origin,
    allowLoopbackHttp: true,
    getAccessToken: () => 'cf-secret-bearer',
  });

  // 1. initialize sends default protocol version, stores returned session ID + negotiated protocol version.
  await cf.initialize();
  assert.equal(seenHeaders[0].sessionId, null);
  assert.equal(seenHeaders[0].protocolVersion, '2025-03-26');
  assert.equal(JSON.stringify(cf.getStats()).includes('cf-sess-token-001'), false);

  // 2. tools/list echoes Mcp-Session-Id and negotiated MCP-Protocol-Version.
  await cf.listTools({ refresh: true });
  assert.equal(seenHeaders[1].sessionId, 'cf-sess-token-001');
  assert.equal(seenHeaders[1].protocolVersion, '2025-11-25');

  // 3. tools/call rotates Mcp-Session-Id when server issues a new one.
  const callRes = await cf.callTool('mcp__cloudforge__list_repos', {});
  assert.equal(callRes.content[0].text, 'called-ok');
  assert.equal(seenHeaders[2].sessionId, 'cf-sess-token-001');

  // 4. 404 clears stale session ID so subsequent request does not replay it.
  expireNext = true;
  await assert.rejects(() => cf.listTools({ refresh: true }), err => err.status === 404);
  assert.equal(seenHeaders[3].sessionId, 'cf-sess-token-002');
  await cf.listTools({ refresh: true });
  assert.equal(seenHeaders[4].sessionId, null);

  // 5. Invalid Mcp-Session-Id header is rejected.
  sendBadSession = true;
  await assert.rejects(() => cf.listTools({ refresh: true }), err => err.code === 'CLOUDFORGE_INVALID_SESSION');
});

test('Round 2 adapter network hardening: strips %zone before net.isIP() and blocks link-local/Teredo/benchmark IPv6', async () => {
  const { assertSafeResolvedHostname, fetchBounded } = await import('../src/network.mjs');

  for (const badAddr of ['fe80::1%eth0', '2001::1', '2001:2::1']) {
    await assert.rejects(
      () => assertSafeResolvedHostname('https://scoped.example.test/v1', {
        allowLoopbackHttp: false,
        allowPrivateNetwork: false,
        dnsLookup: async () => [{ address: badAddr, family: 6 }],
      }),
      err => err?.code === 'UNSAFE_TARGET_URL',
      `Expected assertSafeResolvedHostname to reject ${badAddr}`,
    );
    await assert.rejects(
      () => fetchBounded('https://scoped.example.test/v1', {
        allowLoopbackHttp: false,
        allowPrivateNetwork: false,
        dnsLookup: async () => [{ address: badAddr, family: 6 }],
        timeoutMs: 2000,
      }),
      err => err?.code === 'UNSAFE_TARGET_URL',
      `Expected fetchBounded to reject ${badAddr}`,
    );
  }

  // Public IPv6 address with a %zone suffix passes IP classification without failing net.isIP().
  await assertSafeResolvedHostname('https://scoped.example.test/v1', {
    allowLoopbackHttp: false,
    allowPrivateNetwork: false,
    dnsLookup: async () => [{ address: '2001:4860:4860::8888%eth0', family: 6 }],
  });
});

test('CloudForge OAuth rejects mismatched tokenEndpoint origin and provider exposes getApprovalContext', async () => {
  const { createCloudForgeToolProvider } = adaptersPlugin;
  const cf = createCloudForgeClient({
    origin: 'https://forge.example.test',
    fetchImpl: async () => { throw new Error('must not call fetch on mismatched origin'); },
  });
  await assert.rejects(() => cf.exchangeCode({
    tokenEndpoint: 'https://other.example.test/oauth/token',
    clientId: 'c1',
    code: 'k',
    redirectUri: 'http://127.0.0.1:9999/cb',
    codeVerifier: 'v',
  }), /origin mismatch/i);
  await assert.rejects(() => cf.refreshToken({
    tokenEndpoint: 'https://other.example.test/oauth/token',
    clientId: 'c1',
    refreshToken: 'rt',
  }), /origin mismatch/i);

  const provider = createCloudForgeToolProvider(cf);
  const ctx = provider.getApprovalContext('mcp__cloudforge__merge_pull_request');
  assert.equal(ctx.mode, 'mcp');
  assert.equal(ctx.serverId, 'cloudforge');
  assert.equal(ctx.origin, 'https://forge.example.test');
  assert.equal(ctx.tool, 'mcp__cloudforge__merge_pull_request');
  assert.match(ctx.policyDigest, /^[a-f0-9]{64}$/);
});
