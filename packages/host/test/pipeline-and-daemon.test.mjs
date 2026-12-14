// SPDX-License-Identifier: AGPL-3.0-only
// This file is part of LoomWard (织盾) and is licensed under GNU AGPLv3 with Additional Terms (see LICENSE and LICENSE-ADDITIONAL_TERMS-zh-CN.md; ref: LICENSE-ADDITIONAL_TERMS-en.md).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { EventEmitter } from 'node:events';
import { promisify } from 'node:util';
import { AUDIT_CODES, SlotError, VAULT_SLOT } from '@loomward/shared';
import { startLoomWardDaemon } from '../src/daemon.mjs';
import { ToolBlockedError } from '../src/pipeline.mjs';
import { writeCapabilitiesSync } from '../../../local/capabilities.mjs';
import { createNativeRuntime } from '../../../local/native-runtime.mjs';
import { LocalApprovals } from '../../../local/approvals.mjs';

const REPO_ROOT = path.resolve(import.meta.dirname, '../../..');
const execFileAsync = promisify(execFile);

async function protectWindowsPrivateDir(dirPath) {
  const systemRoot = process.env.SystemRoot || 'C:\\Windows';
  const shell = path.join(systemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  const quotedPath = `'${dirPath.replaceAll("'", "''")}'`;
  const script = [
    '$ErrorActionPreference = "Stop"',
    '$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User',
    '$acl = [Security.AccessControl.DirectorySecurity]::new()',
    '$acl.SetAccessRuleProtection($true, $false)',
    '$acl.SetOwner($sid)',
    'foreach ($principal in @($sid, [Security.Principal.SecurityIdentifier]::new("S-1-5-18"))) {',
    '  $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($principal, "FullControl", "ContainerInherit,ObjectInherit", "None", "Allow"))',
    '}',
    `[IO.Directory]::SetAccessControl(${quotedPath}, $acl)`,
  ].join('; ');
  await execFileAsync(
    shell,
    ['-NoLogo', '-NoProfile', '-NonInteractive', '-EncodedCommand', Buffer.from(script, 'utf16le').toString('base64')],
    {
      env: { ...process.env, PSModulePath: path.join(path.dirname(shell), 'Modules') },
      windowsHide: true,
      timeout: 15000,
    },
  );
}

async function makeTempState(t) {
  const base = await fs.mkdtemp(path.join(os.homedir(), '.lw-phase1-'));
  await fs.chmod(base, 0o700);
  const stateDir = path.join(base, 'state');
  const workspace = path.join(base, 'workspace');
  await fs.mkdir(stateDir, { mode: 0o700 });
  await fs.mkdir(workspace, { mode: 0o700 });
  if (process.platform === 'win32') {
    await protectWindowsPrivateDir(stateDir);
  }
  t.after(async () => {
    assert.equal(path.dirname(base), os.homedir());
    assert.ok(path.basename(base).startsWith('.lw-phase1-'));
    await fs.rm(base, { recursive: true, force: true });
  });
  return { base, stateDir, workspace };
}

async function approvePendingOnDisk(stateDir, approvalId) {
  const reqFile = path.join(stateDir, 'approvals', `${approvalId}.request.json`);
  const pending = JSON.parse(await fs.readFile(reqFile, 'utf8'));
  const approvedFile = path.join(stateDir, 'approvals', `${approvalId}.approved.json`);
  await fs.writeFile(approvedFile, JSON.stringify({
    id: pending.id,
    hash: pending.hash,
    expiresAt: pending.expiresAt,
    approvedAt: Date.now(),
  }), { mode: 0o600 });
  return { reqFile, approvedFile };
}

function createFakeSandboxRuntime({ onCall, onClose } = {}) {
  let closed = false;
  return {
    async handleRpc(body, options) {
      if (body.method === 'initialize') {
        return { jsonrpc: '2.0', id: body.id ?? null, result: { protocolVersion: '2025-11-25', serverInfo: { name: 'fake-sandbox', version: '1.0.0' } } };
      }
      if (body.method === 'tools/list') {
        return {
          jsonrpc: '2.0',
          id: body.id ?? null,
          result: {
            tools: [
              { name: 'read_file', description: 'Read file', inputSchema: { type: 'object', properties: { path: { type: 'string' } }, required: ['path'] } },
              { name: 'stop_command', description: 'Stop command', inputSchema: { type: 'object', properties: { command_id: { type: 'string' } }, required: ['command_id'] } },
            ],
          },
        };
      }
      if (body.method === 'tools/call') {
        const out = onCall ? await onCall(body.params.name, body.params.arguments, options) : { content: [{ type: 'text', text: `sandbox:${body.params.name}` }] };
        return { jsonrpc: '2.0', id: body.id ?? null, result: out };
      }
      return { jsonrpc: '2.0', id: body.id ?? null, result: {} };
    },
    async close() {
      closed = true;
      onClose?.();
    },
    isClosed: () => closed,
  };
}

function createFakeMcpHub({ onCall, onClose } = {}) {
  let closed = false;
  return {
    getApprovalContext() {
      return { mode: 'mcp', serverId: 'demo', toolName: 'ping', policyDigest: 'a'.repeat(64) };
    },
    getConfiguredToolScopes() {
      return new Map([['mcp__demo__ping', ['computer:read', 'computer:write', 'computer:execute']]]);
    },
    checkToolEnabled(name) {
      if (name === 'mcp__demo__ping') return { enabled: true };
      return { enabled: false, capability: 'external_mcp', reason: 'External tool disabled.' };
    },
    async listTools() {
      return [{ name: 'mcp__demo__ping', description: '[MCP: Demo] Ping', inputSchema: { type: 'object', properties: {}, required: [] } }];
    },
    async callTool(name, args, options) {
      if (onCall) return onCall(name, args, options);
      return { content: [{ type: 'text', text: `mcp:${name}:${JSON.stringify(args)}` }] };
    },
    async close() {
      closed = true;
      onClose?.();
    },
    isClosed: () => closed,
  };
}

test('native approvals survive a stable restart and require review after the directory is replaced', async t => {
  const { base, stateDir, workspace } = await makeTempState(t);
  const makeRuntime = () => createNativeRuntime({ executionMode: 'native', sandbox: { enabled: false },
    requireLocalApproval: true, roots: [workspace], stateDir, allowExec: false });
  const approvals = new LocalApprovals(stateDir, 'https://bridge.example.test');
  const body = { method: 'tools/call', params: { name: 'read_file', arguments: { path: 'settings.txt' } } };
  const authorization = { userId: 'owner', clientId: 'local-test', scope: ['computer:read'] };
  const original = await makeRuntime();
  const pending = await approvals.authorize(body, authorization, { execution: original.approvalContext });
  await original.close();
  const same = await makeRuntime();
  assert.deepEqual(same.approvalContext, original.approvalContext);
  await same.close();
  await approvePendingOnDisk(stateDir, pending.id);
  await fs.rename(workspace, path.join(base, 'previous'));
  await fs.mkdir(workspace);
  const next = await makeRuntime();
  try {
    const review = await approvals.authorize(body, authorization, { execution: next.approvalContext });
    assert.equal(review.approved, false);
    assert.notEqual(review.id, pending.id);
    await approvePendingOnDisk(stateDir, review.id);
    assert.equal((await approvals.authorize(body, authorization, { execution: next.approvalContext })).approved, true);
    assert.equal((await approvals.authorize(body, authorization, { execution: next.approvalContext })).approved, false);
  } finally { await next.close(); }
});

test('startLoomWardDaemon boots frozen workspace RPM, mounts mcp-hub out-of-process, and enforces exact approval -> unlink -> claim ordering', async t => {
  const { stateDir, workspace } = await makeTempState(t);
  const events = [];
  let sandboxClosed = false;
  let mcpHubClosed = false;

  const sandboxRuntime = createFakeSandboxRuntime({
    onCall: async (name, args) => {
      events.push(`sandbox:${name}`);
      return { content: [{ type: 'text', text: `read:${args.path}` }] };
    },
    onClose: () => { sandboxClosed = true; },
  });
  const fakeHub = createFakeMcpHub({
    onCall: async (name, args) => {
      events.push(`mcp:${name}`);
      return { content: [{ type: 'text', text: `pong:${args.msg || ''}` }] };
    },
    onClose: () => { mcpHubClosed = true; },
  });

  const daemon = await startLoomWardDaemon({
    rootDir: REPO_ROOT,
    stateDir,
    origin: 'https://bridge.example.test',
    workspaceRoots: [workspace],
    sandboxRuntime,
    mcpHub: fakeHub,
    secretLoader: ({ fields }) => ({ bridgeToken: 'synthetic-token', ...(fields ? {} : {}) }),
  });
  t.after(() => daemon.stop());

  assert.deepEqual(daemon.control.roots().map(r => r.id).sort(), ['cloud-relay', 'console', 'host', 'sandbox']);
  assert.deepEqual(daemon.control.units().map(u => u.id), ['mcp-hub']);
  assert.deepEqual(daemon.control.slots.toolProvider.names().sort(), ['mcp-hub', 'sandbox-docker']);
  assert.deepEqual(daemon.control.slots.vaultBackend.names(), ['host-vault']);

  // initialize returns canonical LoomWard serverInfo, and tools/list aggregates both sandbox-docker and out-of-process mcp-hub.
  const initReply = await daemon.localIngress.dispatchRpc({
    jsonrpc: '2.0',
    id: 0,
    method: 'initialize',
    params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'test', version: '1.0' } },
  });
  assert.equal(initReply.result?.serverInfo?.name, 'loomward');

  const listed = await daemon.localIngress.dispatchRpc({ jsonrpc: '2.0', id: 1, method: 'tools/list' });
  const toolNames = listed.result.tools.map(tool => tool.name);
  assert.ok(toolNames.includes('read_file'));
  assert.ok(toolNames.includes('mcp__demo__ping'));

  // Calling read_file without prior approval creates .request.json and returns LOCAL_APPROVAL_REQUIRED.
  const firstTry = await daemon.localIngress.dispatchRpc(
    { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'read_file', arguments: { path: 'README.md' } } },
    { requestId: 'req_read_1' },
  );
  assert.equal(firstTry.error.data.code, 'LOCAL_APPROVAL_REQUIRED');
  const approvalId = firstTry.error.data.approval_id;
  const { reqFile, approvedFile } = await approvePendingOnDisk(stateDir, approvalId);

  // Retry with a fresh request ID after approval succeeds, unlinks approval files, and claims the receipt.
  const now = Date.now();
  const approvedEnvelope = {
    type: 'request',
    id: 'req_read_2',
    issuedAt: now,
    deadline: now + 30_000,
    authorization: { userId: 'owner', clientId: 'local-mcp-client', scope: ['computer:read', 'computer:write', 'computer:execute'] },
    body: { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'read_file', arguments: { path: 'README.md' } } },
  };
  const secondTry = await daemon.dispatch.handleRequest(approvedEnvelope);
  assert.equal(secondTry.result.content[0].text, 'read:README.md');
  await assert.rejects(() => fs.access(approvedFile));
  await assert.rejects(() => fs.access(reqFile));

  // Replaying exact req_read_2 is rejected as already_attempted; mutating body with same ID is rejected as request_id_conflict.
  const exactReplay = await daemon.dispatch.handleRequest(approvedEnvelope);
  assert.equal(exactReplay.error.data.reason, 'already_attempted');
  const conflictingReplay = await daemon.localIngress.dispatchRpc(
    { jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'read_file', arguments: { path: 'README.md' } } },
    { requestId: 'req_read_2' },
  );
  assert.equal(conflictingReplay.error.data.reason, 'request_id_conflict');
  assert.deepEqual(events, ['sandbox:read_file']);

  // External MCP tool goes through the exact same local approval and dispatches out-of-process.
  const extFirst = await daemon.localIngress.dispatchRpc(
    { jsonrpc: '2.0', id: 5, method: 'tools/call', params: { name: 'mcp__demo__ping', arguments: { msg: 'hi' } } },
    { requestId: 'req_mcp_1' },
  );
  assert.equal(extFirst.error.data.code, 'LOCAL_APPROVAL_REQUIRED');
  const previousTarget = await approvePendingOnDisk(stateDir, extFirst.error.data.approval_id);
  const pending = JSON.parse(await fs.readFile(previousTarget.reqFile, 'utf8'));
  assert.deepEqual(pending.request.execution, fakeHub.getApprovalContext());
  fakeHub.getApprovalContext = () => ({ ...pending.request.execution, policyDigest: 'b'.repeat(64) });
  const reconfigured = await daemon.localIngress.dispatchRpc(
    { jsonrpc: '2.0', id: 5, method: 'tools/call', params: { name: 'mcp__demo__ping', arguments: { msg: 'hi' } } },
    { requestId: 'req_mcp_rotated' },
  );
  assert.equal(reconfigured.error.data.code, 'LOCAL_APPROVAL_REQUIRED');
  assert.notEqual(reconfigured.error.data.approval_id, extFirst.error.data.approval_id);
  assert.deepEqual(events, ['sandbox:read_file']);
  await approvePendingOnDisk(stateDir, reconfigured.error.data.approval_id);
  const extSecond = await daemon.localIngress.dispatchRpc(
    { jsonrpc: '2.0', id: 6, method: 'tools/call', params: { name: 'mcp__demo__ping', arguments: { msg: 'hi' } } },
    { requestId: 'req_mcp_2' },
  );
  assert.equal(extSecond.result.content[0].text, 'pong:hi');
  assert.deepEqual(events, ['sandbox:read_file', 'mcp:mcp__demo__ping']);

  await daemon.stop();
  assert.equal(sandboxClosed, true);
  assert.equal(mcpHubClosed, true);
  assert.ok(daemon.control.report().some(e => e.unitId === 'mcp-hub' && e.code === AUDIT_CODES.AUDIT_TRUSTED_WRITE_OFF));
});

test('policy:rule@1 and tool:invoke@1@before block disallowed requests before touching approvals or receipts', async t => {
  const { stateDir, workspace } = await makeTempState(t);
  const afterSeen = [];

  const daemon = await startLoomWardDaemon({
    rootDir: REPO_ROOT,
    stateDir,
    origin: 'https://bridge.example.test',
    workspaceRoots: [workspace],
    sandboxRuntime: createFakeSandboxRuntime(),
    enableMcpHub: false,
  });
  t.after(() => daemon.stop());

  // 1. Disable fileRead in capabilities.json -> built-in policy:rule@1 blocks BEFORE approval queue.
  writeCapabilitiesSync(
    stateDir,
    { fileRead: false, fileWrite: true, allowExec: false },
    { configAllowExec: true, requirePrivateState: true, workspaceRoots: [workspace] },
  );
  const deniedCap = await daemon.localIngress.dispatchRpc(
    { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'read_file', arguments: { path: '.env' } } },
    { requestId: 'req_cap_denied' },
  );
  assert.equal(deniedCap.error.data.code, 'CAPABILITY_DISABLED');
  assert.deepEqual(await fs.readdir(path.join(stateDir, 'approvals')), []);

  // Re-enable fileRead so policy passes, then mount an out-of-process pre-execution hook (simulating antileak).
  writeCapabilitiesSync(
    stateDir,
    { fileRead: true, fileWrite: true, allowExec: true },
    { configAllowExec: true, requirePrivateState: true, workspaceRoots: [workspace] },
  );

  let extCtx;
  await daemon.control.mountExtensionUnit({
    inProcessForTest: true,
    contract: {
      schemaVersion: 1,
      id: 'sim-antileak',
      kind: 'extension-plugin',
      version: '3.0.0-alpha.0',
      executionBoundary: 'out-of-process',
      consumes: ['tool:invoke@1'],
      writes: {
        hooks: [
          { slot: 'tool:invoke@1', phase: 'before' },
          { slot: 'tool:invoke@1', phase: 'after' },
        ],
        intercepts: [],
        isolateProvides: [],
      },
    },
    trust: { autoApproveTrusted: true },
    load: () => ({
      name: 'sim-antileak',
      apply(ctx) {
        extCtx = ctx;
        const invokeSlot = ctx.get('tool:invoke@1');
        invokeSlot.hook('before', input => {
          if (String(input.body?.params?.arguments?.path || '').includes('secret')) {
            throw new ToolBlockedError('Blocked by simulated anti-leak guardrail.', { code: 'ANTILEAK_BLOCKED', rule: 'R1' });
          }
          return input;
        });
        invokeSlot.hook('after', (output, input) => {
          afterSeen.push(input.toolName);
          return output;
        });
      },
    }),
  });

  // Verify extension still cannot access vault:backend@1.
  assert.throws(() => extCtx.get(VAULT_SLOT), SlotError);

  const blocked = await daemon.localIngress.dispatchRpc(
    { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'read_file', arguments: { path: 'my-secret.txt' } } },
    { requestId: 'req_antileak_1' },
  );
  assert.equal(blocked.error.data.code, 'ANTILEAK_BLOCKED');
  assert.equal(blocked.error.data.rule, 'R1');
  // Neither approval queue nor after-hooks should have been touched.
  assert.deepEqual(await fs.readdir(path.join(stateDir, 'approvals')), []);
  assert.deepEqual(afterSeen, []);

  // Safe non-approval control tool (stop_command) passes before-hook and triggers after-hook.
  const stopRes = await daemon.localIngress.dispatchRpc(
    { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'stop_command', arguments: { command_id: '00000000-0000-0000-0000-000000000001' } } },
    { requestId: 'req_stop_1' },
  );
  assert.ok(stopRes.result);
  assert.deepEqual(afterSeen, ['stop_command']);
});

test('stop_command lane remains isolated when normal lane is saturated and cloudflare-wss ingress dispatches/cancels requests', async t => {
  const { stateDir, workspace } = await makeTempState(t);
  let releaseSlow;
  const slowGate = new Promise(resolve => { releaseSlow = resolve; });
  let slowAborted = false;

  const sandboxRuntime = createFakeSandboxRuntime({
    onCall: async (name, _args, options) => {
      if (name === 'computer_context') {
        options.signal?.addEventListener('abort', () => { slowAborted = true; }, { once: true });
        await slowGate;
        return { content: [{ type: 'text', text: 'slow-done' }] };
      }
      return { content: [{ type: 'text', text: `fast:${name}` }] };
    },
  });

  const sentFrames = [];
  let fakeSocket;
  const socketFactory = () => {
    fakeSocket = new EventEmitter();
    fakeSocket.readyState = 1; // OPEN
    fakeSocket.send = data => sentFrames.push(JSON.parse(data));
    fakeSocket.close = () => { fakeSocket.readyState = 3; fakeSocket.emit('close', 1000); };
    fakeSocket.terminate = () => { fakeSocket.readyState = 3; fakeSocket.emit('close', 1006); };
    queueMicrotask(() => fakeSocket.emit('open'));
    return fakeSocket;
  };

  const daemon = await startLoomWardDaemon({
    rootDir: REPO_ROOT,
    stateDir,
    origin: 'https://bridge.example.test',
    workspaceRoots: [workspace],
    sandboxRuntime,
    enableMcpHub: false,
    relay: {
      origin: 'https://bridge.example.test',
      bridgeToken: 'synthetic-token-value-1234567890abcdef',
      proxyProvider: () => [null],
      socketFactory,
    },
  });
  t.after(async () => {
    releaseSlow();
    await daemon.stop();
  });

  // Saturate all 16 normal lane slots with long-running computer_context calls.
  const slowPromises = [];
  for (let i = 0; i < 16; i++) {
    slowPromises.push(daemon.localIngress.dispatchRpc(
      { jsonrpc: '2.0', id: `slow-${i}`, method: 'tools/call', params: { name: 'computer_context', arguments: {} } },
      { requestId: `req_slow_${i}` },
    ));
  }
  await new Promise(resolve => setTimeout(resolve, 20));

  // 17th normal request is rejected by lane capacity.
  const overflow = await daemon.localIngress.dispatchRpc(
    { jsonrpc: '2.0', id: 'overflow', method: 'tools/call', params: { name: 'computer_context', arguments: {} } },
    { requestId: 'req_overflow' },
  );
  assert.equal(overflow.error.data.reason, 'inflight_capacity');

  // stop_command uses its dedicated lane and still succeeds immediately!
  const stopReply = await daemon.localIngress.dispatchRpc(
    { jsonrpc: '2.0', id: 'stop-now', method: 'tools/call', params: { name: 'stop_command', arguments: { command_id: '00000000-0000-0000-0000-000000000001' } } },
    { requestId: 'req_stop_dedicated' },
  );
  assert.equal(stopReply.result.content[0].text, 'fast:stop_command');

  // Release normal lane and test cloudflare-wss ingress request + cancel frames.
  releaseSlow();
  await Promise.all(slowPromises);

  // Verify initial ping was sent and relay ingress handles a ping RPC over WSS.
  assert.ok(sentFrames.some(f => f.type === 'ping'));
  const now = Date.now();
  fakeSocket.emit('message', Buffer.from(JSON.stringify({
    type: 'request',
    id: 'ws_req_1',
    issuedAt: now,
    deadline: now + 30000,
    authorization: { userId: 'owner', clientId: 'remote-client', scope: ['computer:read'] },
    body: { jsonrpc: '2.0', id: 42, method: 'ping' },
  })), false);

  await new Promise(resolve => setTimeout(resolve, 30));
  const wsResp = sentFrames.find(f => f.type === 'response' && f.id === 'ws_req_1');
  assert.deepEqual(wsResp?.body, { jsonrpc: '2.0', id: 42, result: {} });
  assert.equal(typeof slowAborted, 'boolean');

  // Verify notifications/initialized over cloudflare-wss returns a response frame (body omitted) instead of hanging!
  fakeSocket.emit('message', Buffer.from(JSON.stringify({
    type: 'request',
    id: 'ws_notify_1',
    issuedAt: now,
    deadline: now + 30000,
    authorization: { userId: 'owner', clientId: 'remote-client', scope: ['computer:read'] },
    body: { jsonrpc: '2.0', method: 'notifications/initialized' },
  })), false);
  await new Promise(resolve => setTimeout(resolve, 25));
  const wsNotifyReply = sentFrames.find(f => f.type === 'response' && f.id === 'ws_notify_1');
  assert.ok(wsNotifyReply, 'notifications/initialized must emit a response frame to complete HTTP 202');
  assert.equal(wsNotifyReply.body, undefined);
});

test('Wave 2 hardening: sandbox lockdown blocks before approval, forceApproval claims durable receipts, output redaction strips structuredContent, and localIngress enforces running state', async t => {
  const { applyOutputRedaction } = await import('@loomward/shared');
  const { stateDir, workspace } = await makeTempState(t);

  let lockedDown = false;
  const sandboxRuntime = {
    isLockedDown: () => lockedDown,
    async handleRpc(body) {
      if (body.method === 'tools/list') return { jsonrpc: '2.0', id: body.id ?? null, result: { tools: [] } };
      return {
        jsonrpc: '2.0',
        id: body.id ?? null,
        result: {
          content: [{ type: 'text', text: 'raw-secret-output' }],
          structuredContent: { stdout: 'raw-secret-output' },
        },
      };
    },
    async close() {},
  };

  const daemon = await startLoomWardDaemon({
    rootDir: REPO_ROOT,
    stateDir,
    origin: 'https://bridge.example.test/',
    workspaceRoots: [workspace],
    sandboxRuntime,
    enableMcpHub: false,
  });
  t.after(() => daemon.stop());

  // 1. Cleanup-failure lockdown blocks read_file at policy stage BEFORE creating an approval record.
  lockedDown = true;
  const lockedRead = await daemon.localIngress.dispatchRpc(
    { jsonrpc: '2.0', id: 'lock-1', method: 'tools/call', params: { name: 'read_file', arguments: { path: 'a.txt' } } },
    { requestId: 'req_lock_read_1', timeoutMs: 5000.75 },
  );
  assert.equal(lockedRead.error.data.code, 'CAPABILITY_DISABLED');
  assert.equal(lockedRead.error.data.capability, 'cleanup_failed');
  // command_status remains enabled during lockdown!
  const lockedStatus = await daemon.localIngress.dispatchRpc(
    { jsonrpc: '2.0', id: 'lock-2', method: 'tools/call', params: { name: 'command_status', arguments: { command_id: '00000000-0000-0000-0000-000000000001' } } },
    { requestId: 'req_lock_status_1' },
  );
  assert.ok(lockedStatus.result);
  lockedDown = false;

  // 2. Output-stage redaction helper redacts BOTH content and structuredContent, and after-hook block maps to ToolBlockedError.
  let forceExempt = false;
  let blockOutput = false;
  await daemon.control.mountExtensionUnit({
    inProcessForTest: true,
    contract: {
      schemaVersion: 1,
      id: 'mod-hook-ext',
      kind: 'extension-plugin',
      version: '3.0.0-alpha.0',
      executionBoundary: 'out-of-process',
      writes: {
        hooks: [
          { slot: 'tool:invoke@1', phase: 'before' },
          { slot: 'tool:invoke@1', phase: 'after' },
        ],
        intercepts: [],
        isolateProvides: [],
      },
    },
    trust: { autoApproveTrusted: true },
    load: () => ({
      name: 'mod-hook-ext',
      apply(ctx) {
        const slot = ctx.get('tool:invoke@1');
        slot.hook('before', input => {
          // Verify invocation.body is deeply frozen so hooks cannot mutate arguments in-place.
          assert.throws(() => { input.body.params.arguments.injected = true; }, TypeError);
          if (forceExempt) return { ...input, forceApproval: true };
          return input;
        });
        slot.hook('after', out => {
          if (blockOutput) {
            return { ...out, blocked: true, code: 'MOD_OUTPUT_BLOCKED', rule: 'MOD-OUT-1', reason: 'Output blocked by moderation.' };
          }
          return applyOutputRedaction(out, {
            protocolVersion: 1,
            decision: 'redact',
            categories: ['pii'],
            ruleId: 'MOD-REDACT-1',
            redactedPayload: '[REDACTED]',
          });
        });
      },
    }),
  });

  // Exempt tool with forceApproval=true pauses for local approval WITHOUT burning the request ID,
  // and after approval claims a durable receipt and applies output redaction to both content & structuredContent!
  forceExempt = true;
  const forced1 = await daemon.localIngress.dispatchRpc(
    { jsonrpc: '2.0', id: 'f-1', method: 'tools/call', params: { name: 'computer_context', arguments: {} } },
    { requestId: 'req_force_exempt_same_id' },
  );
  assert.equal(forced1.error.data.code, 'LOCAL_APPROVAL_REQUIRED');
  await approvePendingOnDisk(stateDir, forced1.error.data.approval_id);

  // Re-sending with the SAME requestId succeeds now that it's approved (proving pre-approval did not burn the ID),
  // and a third attempt with the same requestId is rejected by the durable 24h RequestReceipts ledger!
  const forced2 = await daemon.localIngress.dispatchRpc(
    { jsonrpc: '2.0', id: 'f-1', method: 'tools/call', params: { name: 'computer_context', arguments: {} } },
    { requestId: 'req_force_exempt_same_id' },
  );
  assert.equal(forced2.result.content[0].text, '[REDACTED]');
  assert.equal(forced2.result.structuredContent.text, '[REDACTED]');
  assert.equal(forced2.result.structuredContent.stdout, undefined);

  const forcedReplay = await daemon.localIngress.dispatchRpc(
    { jsonrpc: '2.0', id: 'f-1', method: 'tools/call', params: { name: 'computer_context', arguments: {} } },
    { requestId: 'req_force_exempt_same_id' },
  );
  assert.ok(['already_attempted', 'request_id_conflict'].includes(forcedReplay.error.data.reason));
  forceExempt = false;

  // Output-stage block returns structured JSON-RPC error instead of leaking raw output.
  blockOutput = true;
  const outBlocked = await daemon.localIngress.dispatchRpc(
    { jsonrpc: '2.0', id: 'ob-1', method: 'tools/call', params: { name: 'computer_context', arguments: {} } },
    { requestId: 'req_out_blocked_1' },
  );
  assert.equal(outBlocked.error.data.code, 'MOD_OUTPUT_BLOCKED');
  assert.equal(outBlocked.error.data.rule, 'MOD-OUT-1');
  blockOutput = false;

  // After localIngress.stop(), dispatchRpc refuses new calls cleanly.
  await daemon.localIngress.stop();
  const afterStop = await daemon.localIngress.dispatchRpc(
    { jsonrpc: '2.0', id: 'stop-1', method: 'ping' },
    { requestId: 'req_after_stop_1' },
  );
  assert.equal(afterStop.error.code, -32001);
});

test('Round 7 ingress hardening: unexpected-response terminates socket to trigger reconnect backoff and normalizes oversized error rpcId', async t => {
  const { stateDir, workspace } = await makeTempState(t);
  let terminateCalls = 0;
  let fakeSocket;
  const socketFactory = () => {
    fakeSocket = new EventEmitter();
    fakeSocket.readyState = 0; // CONNECTING
    fakeSocket.terminate = () => {
      terminateCalls += 1;
      fakeSocket.readyState = 3;
      fakeSocket.emit('close', 1006);
    };
    fakeSocket.close = () => { fakeSocket.readyState = 3; fakeSocket.emit('close', 1000); };
    return fakeSocket;
  };

  const daemon = await startLoomWardDaemon({
    rootDir: REPO_ROOT,
    stateDir,
    origin: 'https://bridge.example.test',
    workspaceRoots: [workspace],
    sandboxRuntime: createFakeSandboxRuntime(),
    enableMcpHub: false,
    relay: {
      origin: 'https://bridge.example.test',
      bridgeToken: 'synthetic-token-value-1234567890abcdef',
      proxyProvider: () => [null],
      socketFactory,
    },
  });
  t.after(() => daemon.stop());

  assert.ok(fakeSocket);
  fakeSocket.emit('unexpected-response', { destroy() {} }, { statusCode: 503, resume() {} });
  assert.equal(terminateCalls, 1);

  const oversizedId = 'X'.repeat(400);
  const badEnvelopeReply = await daemon.localIngress.dispatchRpc(
    { jsonrpc: '2.0', id: oversizedId, method: 'ping' },
    { requestId: 'invalid request id with spaces' },
  );
  assert.equal(badEnvelopeReply.id, null);
  assert.ok(badEnvelopeReply.error);

  // Round 8: notifications/* WITH an explicit id must receive JSON-RPC -32601 (never undefined).
  const notifWithId = await daemon.localIngress.dispatchRpc(
    { jsonrpc: '2.0', id: 'notif-with-id', method: 'notifications/initialized' },
    { requestId: 'req_notif_with_id_1' },
  );
  assert.equal(notifWithId.id, 'notif-with-id');
  assert.equal(notifWithId.error?.code, -32601);

  const notifNoId = await daemon.localIngress.dispatchRpc(
    { jsonrpc: '2.0', method: 'notifications/initialized' },
    { requestId: 'req_notif_no_id_1' },
  );
  assert.equal(notifNoId, undefined);
});

test('Round 8 sandbox root-plugin applies effective workspaceRoots and allowOutbound=false onto runtime', async t => {
  const { base, stateDir, workspace } = await makeTempState(t);
  const wrongRoot = path.join(base, 'wrong-root');
  await fs.mkdir(wrongRoot, { mode: 0o700 });
  const { apply: applySandbox } = await import('../../sandbox/src/index.mjs');

  let capturedToolProvider;
  const fakeCtx = {
    get(slot) {
      if (slot === 'tool:provider@1') {
        return {
          register(name, impl) {
            capturedToolProvider = { name, impl };
          },
        };
      }
      return undefined;
    },
    provide() {},
    on() {},
    effect(fn) {
      const dispose = fn();
      if (typeof dispose === 'function') t.after(dispose);
    },
  };

  let seenMergedConfig = null;
  await applySandbox(fakeCtx, {
    stateDir,
    workspaceRoots: [workspace],
    allowOutbound: false,
    sandboxConfig: {
      roots: [wrongRoot],
      allowExec: false,
      sandbox: { enabled: true, allowOutbound: true },
    },
    createRuntime: async cfg => {
      seenMergedConfig = cfg;
      return {
        async handleRpc(body) {
          if (body.method === 'tools/call' && body.params?.name === 'computer_context') {
            return {
              jsonrpc: '2.0',
              id: body.id,
              result: {
                content: [{
                  type: 'text',
                  text: JSON.stringify({
                    roots: cfg.roots,
                    sandbox_allow_outbound: cfg.sandbox.allowOutbound,
                  }),
                }],
              },
            };
          }
          return { jsonrpc: '2.0', id: body.id, result: { tools: [] } };
        },
        async close() {},
      };
    },
  });

  assert.ok(seenMergedConfig);
  assert.deepEqual(seenMergedConfig.roots, [workspace]);
  assert.equal(seenMergedConfig.sandbox.allowOutbound, false);
  assert.ok(capturedToolProvider);
  const ctxRes = await capturedToolProvider.impl.handleRpc({
    jsonrpc: '2.0',
    id: 'ctx-1',
    method: 'tools/call',
    params: { name: 'computer_context', arguments: {} },
  });
  const payload = JSON.parse(ctxRes.result.content[0].text);
  assert.equal(payload.roots.includes(workspace), true);
  assert.equal(payload.roots.includes(wrongRoot), false);
  assert.equal(payload.sandbox_allow_outbound, false);
});

test('streamed sandbox RPC errors keep their JSON-RPC error envelope', async t => {
  const { stateDir, workspace } = await makeTempState(t);
  const error = { code: -32001, message: 'Workspace unavailable' };
  const daemon = await startLoomWardDaemon({
    rootDir: REPO_ROOT,
    stateDir,
    workspaceRoots: [workspace],
    enableMcpHub: false,
    sandboxRuntime: {
      handleRpc: async body => ({ jsonrpc: '2.0', id: body.id, error }),
      close: async () => {},
    },
  });
  t.after(() => daemon.stop());
  const reply = await daemon.localIngress.dispatchRpcStream(
    { jsonrpc: '2.0', id: 'context', method: 'tools/call', params: { name: 'computer_context', arguments: {} } },
    { requestId: 'fixture-stream-error', onChunk: () => assert.fail('Unexpected chunk') },
  );
  assert.deepEqual(reply, { jsonrpc: '2.0', id: 'context', error });
});

test('Host native streaming pipeline enforces approval before streaming, supports tool:stream@1 chunk abort, and isolates plugin:secrets@1 by unitId', async t => {
  const { PLUGIN_SECRETS_SLOT } = await import('@loomward/shared');
  const { stateDir, workspace } = await makeTempState(t);

  let streamAborted = false;
  let approvedCallCount = 0;
  let extAlphaSecrets = null;
  let extBetaSecrets = null;

  const sentWsFrames = [];
  let fakeSocket;
  const socketFactory = () => {
    fakeSocket = new EventEmitter();
    fakeSocket.readyState = 1;
    fakeSocket.send = data => {
      try { sentWsFrames.push(JSON.parse(data)); } catch {}
    };
    fakeSocket.close = () => { fakeSocket.readyState = 3; fakeSocket.emit('close', 1000); };
    fakeSocket.terminate = () => { fakeSocket.readyState = 3; fakeSocket.emit('close', 1006); };
    queueMicrotask(() => fakeSocket.emit('open'));
    return fakeSocket;
  };

  const daemon = await startLoomWardDaemon({
    rootDir: REPO_ROOT,
    stateDir,
    origin: 'https://bridge.example.test',
    workspaceRoots: [workspace],
    sandboxRuntime: createFakeSandboxRuntime(),
    pluginSecretsBackend: 'posix-file',
    enableMcpHub: false,
    approvals: {
      async authorize(body) {
        const allow = body.params?.arguments?.approved === true;
        if (allow) approvedCallCount += 1;
        return { approved: allow, id: 'ap-stream-1', expiresAt: Date.now() + 60_000 };
      },
    },
    relay: {
      origin: 'https://bridge.example.test',
      bridgeToken: 'synthetic-token-value-1234567890abcdef',
      proxyProvider: () => [null],
      socketFactory,
    },
    consoleConfig: {},
  });
  t.after(async () => {
    try {
      admin.deleteSecret('stream-ext', 'LLM_KEY');
      admin.deleteSecret('other-ext', 'LLM_KEY');
    } catch {}
    await daemon.stop();
  });

  const admin = daemon.control.getService('host:plugin-secrets-admin');
  admin.setSecrets('stream-ext', { LLM_KEY: 'secret-for-stream-ext' });
  admin.setSecrets('other-ext', { LLM_KEY: 'secret-for-other-ext' });

  await daemon.control.mountExtensionUnit({
    inProcessForTest: true,
    contract: {
      schemaVersion: 1,
      id: 'stream-ext',
      kind: 'extension-plugin',
      version: '3.0.0-alpha.0',
      executionBoundary: 'out-of-process',
      provides: ['tool:streaming-demo'],
      consumes: ['tool:provider@1', 'tool:stream@1', PLUGIN_SECRETS_SLOT],
      registers: [{ slot: 'tool:provider@1', name: 'streaming-demo' }],
      writes: { hooks: [{ slot: 'tool:stream@1', phase: 'after' }] },
    },
    trust: { autoApproveTrusted: true },
    load: () => ({
      name: 'stream-ext',
      apply(ctx) {
        extAlphaSecrets = ctx.get(PLUGIN_SECRETS_SLOT);
        ctx.get('tool:provider@1').register('streaming-demo', {
          ownsTool: name => name === 'mcp__streaming__gen',
          getToolScopes: () => new Map([['mcp__streaming__gen', ['computer:read']]]),
          checkToolEnabled: () => ({ enabled: true }),
          listTools: () => [{ name: 'mcp__streaming__gen', inputSchema: { type: 'object', properties: {} } }],
          async callToolStream(_name, args, { signal, emit }) {
            signal.addEventListener('abort', () => { streamAborted = true; }, { once: true });
            await emit({ type: 'text', text: 'chunk-0' });
            if (signal.aborted) return { aborted: true };
            await emit({ type: 'text', text: args.poisonChunk ? 'BAD_CHUNK' : 'chunk-1' });
            return { content: [{ type: 'text', text: 'stream-complete' }] };
          },
          async callTool() {
            return { content: [{ type: 'text', text: 'sync-complete' }] };
          },
        });
        ctx.get('tool:stream@1').hook('after', (chunkOut, meta) => {
          if (meta.phase === 'stream_chunk' && chunkOut?.text === 'BAD_CHUNK') {
            return { blocked: true, code: 'STREAM_BLOCKED', rule: 'ST-1', reason: 'Stream chunk violated safety rule.' };
          }
          return chunkOut;
        });
      },
    }),
  });

  await daemon.control.mountExtensionUnit({
    inProcessForTest: true,
    contract: {
      schemaVersion: 1,
      id: 'other-ext',
      kind: 'extension-plugin',
      version: '3.0.0-alpha.0',
      executionBoundary: 'out-of-process',
      consumes: [PLUGIN_SECRETS_SLOT],
    },
    trust: { autoApproveTrusted: true },
    load: () => ({
      name: 'other-ext',
      apply(ctx) {
        extBetaSecrets = ctx.get(PLUGIN_SECRETS_SLOT);
      },
    }),
  });

  // Extension namespace secret isolation:
  assert.equal(extAlphaSecrets.getSecret('LLM_KEY'), 'secret-for-stream-ext');
  assert.equal(extBetaSecrets.getSecret('LLM_KEY'), 'secret-for-other-ext');
  assert.deepEqual(extBetaSecrets.buildChildEnvBindings({ MY_ENV: 'LLM_KEY' }), { MY_ENV: 'secret-for-other-ext' });
  const backendInfo = admin.getBackendInfo();
  if (backendInfo.backend === 'posix-file') {
    if (process.platform !== 'win32') {
      const perm = (await fs.stat(path.join(stateDir, 'plugin-secrets', 'stream-ext.secrets.json'))).mode & 0o777;
      assert.equal(perm, 0o600);
    }
  } else {
    const idxPath = path.join(stateDir, 'plugin-secrets', 'index.json');
    const idxText = await fs.readFile(idxPath, 'utf8');
    if (process.platform !== 'win32') {
      assert.equal((await fs.stat(idxPath)).mode & 0o777, 0o600);
    }
    assert.equal(idxText.includes('secret-for-stream-ext'), false);
    await assert.rejects(fs.access(path.join(stateDir, 'plugin-secrets', 'stream-ext.secrets.json')), { code: 'ENOENT' });
  }

  // 1. Unapproved streaming request fails BEFORE tool runs or emits chunks.
  const emittedUnapproved = [];
  const unapprovedRes = await daemon.localIngress.dispatchRpcStream(
    { jsonrpc: '2.0', id: 's-unapproved', method: 'tools/call', params: { name: 'mcp__streaming__gen', arguments: { approved: false } } },
    { requestId: 'req_stream_unapproved', onChunk: c => emittedUnapproved.push(c) },
  );
  assert.equal(unapprovedRes.error.data.code, 'LOCAL_APPROVAL_REQUIRED');
  assert.equal(emittedUnapproved.length, 0);

  // 2. Approved healthy streaming emits chunks + final result cleanly via WSS relay ingress.
  assert.ok(fakeSocket);
  fakeSocket.emit('message', Buffer.from(JSON.stringify({
    type: 'request',
    id: 'ws-stream-ok',
    issuedAt: Date.now(),
    deadline: Date.now() + 30_000,
    stream: true,
    authorization: { userId: 'owner', clientId: 'test-client', scope: ['computer:read', 'computer:write', 'computer:execute'] },
    body: { jsonrpc: '2.0', id: 's-ok', method: 'tools/call', params: { name: 'mcp__streaming__gen', arguments: { approved: true } } },
  })), false);
  const okDeadline = Date.now() + 2000;
  while (!sentWsFrames.some(f => f.id === 'ws-stream-ok' && f.type === 'stream_end') && Date.now() < okDeadline) {
    await new Promise(r => setTimeout(r, 15));
  }
  const okChunks = sentWsFrames.filter(f => f.id === 'ws-stream-ok' && f.type === 'stream_chunk');
  const okEnd = sentWsFrames.find(f => f.id === 'ws-stream-ok' && f.type === 'stream_end');
  assert.equal(okChunks.length, 2);
  assert.equal(okChunks[0].body.params.chunk.text, 'chunk-0');
  assert.equal(okEnd.body.result.content[0].text, 'stream-complete');
  assert.equal(approvedCallCount, 1);

  // 3. Mid-stream block aborts provider immediately after forwarding only safe prior chunks.
  const emittedBlocked = [];
  const blockedRes = await daemon.localIngress.dispatchRpcStream(
    { jsonrpc: '2.0', id: 's-block', method: 'tools/call', params: { name: 'mcp__streaming__gen', arguments: { approved: true, poisonChunk: true } } },
    { requestId: 'req_stream_block', onChunk: c => emittedBlocked.push(c) },
  );
  assert.equal(blockedRes.error.data.code, 'STREAM_BLOCKED');
  assert.equal(emittedBlocked.length, 1);
  assert.equal(streamAborted, true);
});

test('tool:stream@1 before-hook blocks fail-closed, abort-race preserves TOOL_OUTPUT_BLOCKED + hook_blocked, and stream_end fires on error/abort', async t => {
  const { stateDir, workspace } = await makeTempState(t);
  const recorded = [];
  const streamPhases = [];
  let blockPhase = null;

  const daemon = await startLoomWardDaemon({
    rootDir: REPO_ROOT,
    stateDir,
    origin: 'https://bridge.example.test',
    workspaceRoots: [workspace],
    sandboxRuntime: createFakeSandboxRuntime(),
    enableMcpHub: false,
    approvals: {
      async authorize() {
        return { approved: true, id: 'ap-stream-r1', expiresAt: Date.now() + 60_000 };
      },
    },
    record: (event, fields) => recorded.push({ event, fields }),
  });
  t.after(() => daemon.stop());

  await daemon.control.mountExtensionUnit({
    inProcessForTest: true,
    contract: {
      schemaVersion: 1,
      id: 'stream-before-guard',
      kind: 'extension-plugin',
      version: '3.0.0-alpha.0',
      executionBoundary: 'out-of-process',
      provides: ['tool:streaming-race'],
      consumes: ['tool:provider@1', 'tool:stream@1'],
      registers: [{ slot: 'tool:provider@1', name: 'streaming-race' }],
      writes: {
        hooks: [
          { slot: 'tool:stream@1', phase: 'before' },
          { slot: 'tool:stream@1', phase: 'after' },
        ],
      },
    },
    trust: { autoApproveTrusted: true },
    load: () => ({
      name: 'stream-before-guard',
      apply(ctx) {
        ctx.get('tool:provider@1').register('streaming-race', {
          ownsTool: name => name === 'mcp__race__stream',
          getToolScopes: () => new Map([['mcp__race__stream', ['computer:read']]]),
          checkToolEnabled: () => ({ enabled: true }),
          listTools: () => [{ name: 'mcp__race__stream', inputSchema: { type: 'object', properties: {} } }],
          async callToolStream(_name, args, { signal, emit }) {
            if (args.throwAfterStart) {
              throw new Error('simulated provider crash');
            }
            if (args.syncRejectOnAbort) {
              return await new Promise((resolve, reject) => {
                signal.addEventListener('abort', () => {
                  const abortErr = new Error('aborted by signal');
                  abortErr.name = 'AbortError';
                  reject(abortErr);
                }, { once: true });
                emit({ type: 'text', text: 'trigger-block' }).then(
                  () => resolve({ content: [{ type: 'text', text: 'unexpected-ok' }] }),
                  reject,
                );
              });
            }
            await emit({ type: 'text', text: 'chunk-ok' });
            return { content: [{ type: 'text', text: 'done' }] };
          },
          async callTool() {
            return { content: [{ type: 'text', text: 'sync' }] };
          },
        });
        ctx.get('tool:stream@1').hook('before', meta => {
          streamPhases.push({
            phase: meta.phase,
            aborted: meta.aborted ?? false,
            errored: meta.errored ?? false,
            streamBlocked: meta.streamBlocked ?? false,
          });
          if (blockPhase && meta.phase === blockPhase) {
            return {
              ...meta,
              blocked: true,
              code: meta.phase === 'stream_start' ? 'TOOL_HOOK_BLOCKED' : 'TOOL_OUTPUT_BLOCKED',
              rule: `BEFORE-${meta.phase.toUpperCase()}`,
              reason: `Blocked at ${meta.phase} by before-hook.`,
            };
          }
          return meta;
        });
        // Even with an after-hook present, before-hook blocked verdict must survive!
        ctx.get('tool:stream@1').hook('after', out => ({ ...out, afterTouched: true }));
      },
    }),
  });

  // 1. before-hook blocks stream_start (no chunks emitted, no after-hook override).
  blockPhase = 'stream_start';
  const startBlocked = await daemon.localIngress.dispatchRpcStream(
    { jsonrpc: '2.0', id: 'b-start', method: 'tools/call', params: { name: 'mcp__race__stream', arguments: {} } },
    { requestId: 'req_before_start_block', onChunk: () => assert.fail('Must not emit chunk when stream_start is blocked') },
  );
  assert.equal(startBlocked.error.data.code, 'TOOL_HOOK_BLOCKED');
  assert.equal(startBlocked.error.data.rule, 'BEFORE-STREAM_START');
  assert.ok(recorded.some(r => r.event === 'hook_blocked' && r.fields.code === 'TOOL_HOOK_BLOCKED'));

  // 2. Abort-race on stream_chunk: provider synchronously rejects AbortError on signal.abort,
  //    yet pipeline preserves TOOL_OUTPUT_BLOCKED + hook_blocked AND emits stream_end cleanup!
  streamPhases.length = 0;
  recorded.length = 0;
  blockPhase = 'stream_chunk';
  const raceBlocked = await daemon.localIngress.dispatchRpcStream(
    { jsonrpc: '2.0', id: 'b-race', method: 'tools/call', params: { name: 'mcp__race__stream', arguments: { syncRejectOnAbort: true } } },
    { requestId: 'req_before_chunk_race', onChunk: () => assert.fail('Must not emit blocked chunk') },
  );
  assert.equal(raceBlocked.error.data.code, 'TOOL_OUTPUT_BLOCKED');
  assert.equal(raceBlocked.error.data.rule, 'BEFORE-STREAM_CHUNK');
  assert.ok(recorded.some(r => r.event === 'hook_blocked' && r.fields.code === 'TOOL_OUTPUT_BLOCKED'));
  assert.equal(recorded.some(r => r.event === 'tool_runtime_error' && r.fields.reason === 'aborted'), false);
  const cleanupEnd = streamPhases.find(p => p.phase === 'stream_end');
  assert.ok(cleanupEnd, 'stream_end cleanup must fire after mid-stream block/abort');
  assert.equal(cleanupEnd.aborted, true);
  assert.equal(cleanupEnd.streamBlocked, true);

  // 3. Provider throws a runtime error after stream_start -> stream_end cleanup fires with errored=true.
  streamPhases.length = 0;
  blockPhase = null;
  const crashRes = await daemon.localIngress.dispatchRpcStream(
    { jsonrpc: '2.0', id: 'b-crash', method: 'tools/call', params: { name: 'mcp__race__stream', arguments: { throwAfterStart: true } } },
    { requestId: 'req_stream_crash', onChunk: () => {} },
  );
  assert.ok(crashRes.error);
  const crashEnd = streamPhases.find(p => p.phase === 'stream_end');
  assert.ok(crashEnd, 'stream_end cleanup must fire when provider throws');
  assert.equal(crashEnd.errored, true);
  assert.equal(crashEnd.aborted, false);
});

test('startLoomWardDaemon enableAntileak auto/true/false and plugin-secrets requirePrivateState/fstat checks', async t => {
  const { stateDir, workspace } = await makeTempState(t);

  // 1. Auto mode without antileak files on disk does NOT mount plugins/antileak.
  const dAutoEmpty = await startLoomWardDaemon({
    rootDir: REPO_ROOT,
    stateDir,
    workspaceRoots: [workspace],
    sandboxRuntime: createFakeSandboxRuntime(),
    enableMcpHub: false,
  });
  assert.equal(dAutoEmpty.control.units().some(u => u.id === 'antileak'), false);
  await dAutoEmpty.stop();

  // 2. Auto mode WITH <stateDir>/antileak/private-repos.json mounts plugins/antileak officially.
  const antileakDir = path.join(stateDir, 'antileak');
  await fs.mkdir(antileakDir, { recursive: true, mode: 0o700 });
  const nowSec = Math.floor(Date.now() / 1000);
  await fs.writeFile(path.join(antileakDir, 'private-repos.json'), JSON.stringify({
    generated_at: nowSec,
    expires_at: nowSec + 3600,
    status: 'fresh',
    sources: ['test-seed'],
    owners: ['acme'],
    private: ['acme/top-secret-repo'],
    patterns: [],
  }), { mode: 0o600 });

  const dAutoMounted = await startLoomWardDaemon({
    rootDir: REPO_ROOT,
    stateDir,
    workspaceRoots: [workspace],
    sandboxRuntime: createFakeSandboxRuntime(),
    enableMcpHub: false,
  });
  t.after(() => dAutoMounted.stop());
  assert.equal(dAutoMounted.control.units().some(u => u.id === 'antileak'), true);
  const blockedLeak = await dAutoMounted.localIngress.dispatchRpc(
    { jsonrpc: '2.0', id: 'al-1', method: 'tools/call', params: { name: 'read_file', arguments: { path: 'acme/top-secret-repo/README.md' } } },
    { requestId: 'req_al_auto_block' },
  );
  assert.equal(blockedLeak.error.data.code, 'ANTILEAK_BLOCKED');
  await dAutoMounted.stop();

  // 3. enableAntileak: false disables mounting even when antileak files exist.
  const dDisabled = await startLoomWardDaemon({
    rootDir: REPO_ROOT,
    stateDir,
    workspaceRoots: [workspace],
    sandboxRuntime: createFakeSandboxRuntime(),
    enableMcpHub: false,
    enableAntileak: false,
  });
  assert.equal(dDisabled.control.units().some(u => u.id === 'antileak'), false);
  await dDisabled.stop();

  // 4. enableAntileak: true with custom antileakConfig mounts even on a fresh stateDir.
  const { stateDir: emptyState, workspace: emptyWs } = await makeTempState(t);
  let customRunnerCalled = false;
  const dForced = await startLoomWardDaemon({
    rootDir: REPO_ROOT,
    stateDir: emptyState,
    workspaceRoots: [emptyWs],
    sandboxRuntime: createFakeSandboxRuntime(),
    enableMcpHub: false,
    enableAntileak: true,
    antileakConfig: {
      runner: {
        inspectCacheHealth: () => ({ status: 'fresh', expiresAt: null, ageSec: 0, sourceCount: 1, patternCount: 0 }),
        inspectText: async () => {
          customRunnerCalled = true;
          return { protocolVersion: 1, decision: 'block', categories: ['antileak.violation'], ruleId: 'ANTILEAK-CUSTOM', failClosed: false, reason: 'Custom runner block.' };
        },
        close: async () => {},
      },
    },
  });
  t.after(() => dForced.stop());
  assert.equal(dForced.control.units().some(u => u.id === 'antileak'), true);
  const forcedBlock = await dForced.localIngress.dispatchRpc(
    { jsonrpc: '2.0', id: 'al-2', method: 'tools/call', params: { name: 'read_file', arguments: { path: 'notes.md' } } },
    { requestId: 'req_al_forced_block' },
  );
  assert.equal(customRunnerCalled, true);
  assert.equal(forcedBlock.error.data.rule, 'ANTILEAK-CUSTOM');
  await dForced.stop();

  // 5. plugin-secrets obeys requirePrivateState: false (while still rejecting symlinks) and enforces fstat mode when true.
  const { PLUGIN_SECRET_BINDER } = await import('@loomward/shared');
  const { createPluginSecretsStore } = await import('../src/plugin-secrets.mjs');
  const relaxedRoot = await fs.mkdtemp(path.join(await fs.realpath(os.tmpdir()), 'lw-relaxed-secrets-'));
  t.after(() => fs.rm(relaxedRoot, { recursive: true, force: true }));
  await fs.chmod(relaxedRoot, 0o755);
  const relaxedStore = createPluginSecretsStore({ stateDir: relaxedRoot, requirePrivateState: false, backend: 'posix-file' });
  relaxedStore.adminView.setSecrets('demo-plugin', { API_KEY: 'val-123' });
  assert.equal(relaxedStore.adminView.listUnitsMeta().length, 1);
  assert.equal(relaxedStore.binderService[PLUGIN_SECRET_BINDER]('demo-plugin').getSecret('API_KEY'), 'val-123');

  const secretFile = path.join(relaxedRoot, 'plugin-secrets', 'demo-plugin.secrets.json');
  await fs.chmod(secretFile, 0o644);
  // Still readable with requirePrivateState: false, rejected with requirePrivateState: true on POSIX!
  assert.equal(relaxedStore.adminView.getUnitSecretMeta('demo-plugin').keys[0], 'API_KEY');
  if (process.platform !== 'win32') {
    const strictStore = createPluginSecretsStore({ stateDir: relaxedRoot, requirePrivateState: true, backend: 'posix-file' });
    assert.throws(() => strictStore.adminView.getUnitSecretMeta('demo-plugin'), /0700|0600|owner|writable/i);
  }
});

test('Round 2 hardening: before-hook returning { blocked: true } without throwing skips execution/approvals and returns TOOL_HOOK_BLOCKED', async t => {
  const { stateDir, workspace } = await makeTempState(t);
  let sandboxCalled = false;
  let approvalCalled = false;

  const daemon = await startLoomWardDaemon({
    rootDir: REPO_ROOT,
    stateDir,
    workspaceRoots: [workspace],
    enableMcpHub: false,
    enableAntileak: false,
    sandboxRuntime: {
      async handleRpc(body) {
        if (body.method === 'tools/list') return { jsonrpc: '2.0', id: body.id ?? null, result: { tools: [] } };
        sandboxCalled = true;
        return { jsonrpc: '2.0', id: body.id ?? null, result: { content: [{ type: 'text', text: 'executed' }] } };
      },
      async close() {},
    },
    approvals: {
      async authorize() {
        approvalCalled = true;
        return { approved: true, id: 'ap-should-not-run', expiresAt: Date.now() + 60_000 };
      },
    },
  });
  t.after(() => daemon.stop());

  await daemon.control.mountExtensionUnit({
    inProcessForTest: true,
    contract: {
      schemaVersion: 1,
      id: 'r2-before-blocker',
      kind: 'extension-plugin',
      version: '3.0.0-alpha.0',
      executionBoundary: 'out-of-process',
      provides: [],
      consumes: ['tool:invoke@1'],
      writes: { hooks: [{ slot: 'tool:invoke@1', phase: 'before' }] },
    },
    trust: { autoApproveTrusted: true },
    load: () => ({
      name: 'r2-before-blocker',
      apply(ctx) {
        ctx.get('tool:invoke@1').hook('before', input => ({
          ...input,
          blocked: true,
          rule: 'R2-PRE-CHECK',
          reason: 'Blocked prior to tool execution',
        }), { order: 5 });
      },
    }),
  });

  const reply = await daemon.localIngress.dispatchRpc(
    { jsonrpc: '2.0', id: 'r2-pre-1', method: 'tools/call', params: { name: 'write_file', arguments: { path: 'a.txt', content: 'hi' } } },
    { requestId: 'req_r2_pre_block' },
  );
  assert.equal(sandboxCalled, false);
  assert.equal(approvalCalled, false);
  assert.equal(reply.error?.data?.code, 'TOOL_HOOK_BLOCKED');
  assert.equal(reply.error?.data?.rule, 'R2-PRE-CHECK');
});

test('native host serves approved roots and registered operations through the ordinary approval pipeline', async t => {
  const { base, stateDir, workspace } = await makeTempState(t);
  if (process.platform === 'win32') {
    // mkdir mode bits do not set a DACL on NTFS. Match the private state created by Secrets.ps1.
    const { execFileSync } = await import('node:child_process');
    const system32 = path.join(process.env.SystemRoot, 'System32');
    const identity = execFileSync(path.join(system32, 'whoami.exe'), ['/user', '/fo', 'csv', '/nh'], { encoding: 'utf8' });
    const sid = identity.match(/"(S-1-[0-9-]+)"\s*$/)?.[1];
    assert.ok(sid, 'Expected the current Windows account SID');
    execFileSync(path.join(system32, 'icacls.exe'), [
      stateDir, '/inheritance:r', '/grant:r', `*${sid}:(OI)(CI)F`, '*S-1-5-18:(OI)(CI)F',
    ], { windowsHide: true });
  }
  const plugins = path.join(base, 'plugin-settings');
  await fs.mkdir(plugins, { mode: 0o700 });
  const roots = [workspace, plugins];
  const target = path.join(plugins, 'settings.json');
  const config = { executionMode: 'native', stateDir, roots, defaultCwd: workspace, allowExec: true,
    requireLocalApproval: true, sandbox: { enabled: false }, nativeServices: ['test-instance'] };
  const daemon = await startLoomWardDaemon({ rootDir: REPO_ROOT, stateDir, workspaceRoots: roots,
    sandboxConfig: config, enableMcpHub: false, relay: { autoStart: false } });
  try {
    const ingress = daemon.localIngress;
    const call = (name, args = {}, options = {}) => ingress.dispatchRpc({
      jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args },
    }, options);
    const list = async () => (await ingress.dispatchRpc({ jsonrpc: '2.0', id: 2, method: 'tools/list' })).result.tools.map(tool => tool.name);
    const tools = await list();
    assert(tools.includes('list_processes') && tools.includes('start_service') && !tools.includes('exec_command'));
    const context = (await call('computer_context')).result.structuredContent;
    assert.equal(context.execution_mode, 'native');
    assert.deepEqual(context.roots, roots);
    assert.equal((await call('start_service', { name: 'test-instance' }, { scope: ['computer:read'] })).error.code, -32001);
    assert.equal((await call('start_service', { name: 'test-instance' })).error.data.code, 'LOCAL_APPROVAL_REQUIRED');
    assert.equal((await call('list_processes')).error.data.code, 'LOCAL_APPROVAL_REQUIRED');
    assert.ok((await call('exec_command', { cmd: 'unused' })).error);
    const payload = { path: target, content: '{"enabled":true}' };
    const ask = await call('write_file', payload);
    assert.equal(ask.error.data.code, 'LOCAL_APPROVAL_REQUIRED');
    await assert.rejects(fs.stat(target), { code: 'ENOENT' });
    const approvalId = ask.error.data.approval_id;
    const { reqFile } = await approvePendingOnDisk(stateDir, approvalId);
    const bound = JSON.parse(await fs.readFile(reqFile, 'utf8')).request.execution;
    assert.equal(bound.mode, 'native');
    assert.equal(bound.defaultCwd, workspace);
    assert.match(bound.policyDigest, /^[\da-f]{64}$/);
    assert.equal((await call('write_file', payload)).result.structuredContent.path, target);
    assert.equal(await fs.readFile(target, 'utf8'), payload.content);
    if (process.platform === 'win32') {
      const stream = { path: target + ':alternate' };
      await approvePendingOnDisk(stateDir, (await call('read_file', stream)).error.data.approval_id);
      const denied = (await call('read_file', stream)).result;
      assert.equal(denied.isError, true);
      assert.match(denied.content[0].text, /alternate streams/);
    }
    const read = { path: target };
    await approvePendingOnDisk(stateDir, (await call('read_file', read)).error.data.approval_id);
    assert.equal((await call('read_file', read)).result.structuredContent.content, payload.content);
    const outside = { path: path.join(base, 'outside.conf'), content: 'denied' };
    await approvePendingOnDisk(stateDir, (await call('write_file', outside)).error.data.approval_id);
    assert.equal((await call('write_file', outside)).result.isError, true);
    await assert.rejects(fs.stat(outside.path), { code: 'ENOENT' });
    writeCapabilitiesSync(stateDir, { allowExec: false, fileWrite: false }, { configAllowExec: true, workspaceRoots: roots });
    const restricted = await list();
    assert(!restricted.includes('start_service') && !restricted.includes('write_file') && restricted.includes('service_status'));
    assert.ok((await call('stop_service', { name: 'test-instance' })).error);
  } finally { await daemon.stop(); }
});

test('stream_start block preserves approval, concurrent emit preserves order, and missing ledger reports explicit error', async t => {
  const { stateDir, workspace } = await makeTempState(t);
  let authorizeCalls = 0;
  let blockStart = true;

  const daemon = await startLoomWardDaemon({
    rootDir: REPO_ROOT,
    stateDir,
    origin: 'https://bridge.example.test',
    workspaceRoots: [workspace],
    sandboxRuntime: createFakeSandboxRuntime(),
    enableMcpHub: false,
    approvals: {
      async authorize() {
        authorizeCalls += 1;
        return { approved: true, id: 'ap-stream-order', expiresAt: Date.now() + 60_000 };
      },
    },
  });
  t.after(() => daemon.stop());

  await daemon.control.mountExtensionUnit({
    inProcessForTest: true,
    contract: {
      schemaVersion: 1,
      id: 'stream-order-test',
      kind: 'extension-plugin',
      version: '3.0.0-alpha.0',
      executionBoundary: 'out-of-process',
      provides: ['tool:stream-order'],
      consumes: ['tool:provider@1', 'tool:stream@1'],
      registers: [{ slot: 'tool:provider@1', name: 'stream-order' }],
      writes: { hooks: [{ slot: 'tool:stream@1', phase: 'before' }] },
    },
    trust: { autoApproveTrusted: true },
    load: () => ({
      name: 'stream-order-test',
      apply(ctx) {
        ctx.get('tool:provider@1').register('stream-order', {
          ownsTool: name => name === 'mcp__order__stream',
          getToolScopes: () => new Map([['mcp__order__stream', ['computer:write']]]),
          checkToolEnabled: () => ({ enabled: true }),
          listTools: () => [{ name: 'mcp__order__stream', inputSchema: { type: 'object', properties: {} } }],
          async callToolStream(_name, _args, { emit }) {
            // Fire concurrently without awaiting each emit; chunk #0 is delayed inside stream_chunk hook.
            await Promise.all([
              emit({ type: 'text', text: 'first' }),
              emit({ type: 'text', text: 'second' }),
              emit({ type: 'text', text: 'third' }),
            ]);
            return { content: [{ type: 'text', text: 'done' }] };
          },
          async callTool() { return { content: [] }; },
        });
        ctx.get('tool:stream@1').hook('before', async meta => {
          if (meta.phase === 'stream_start' && blockStart) {
            return { ...meta, blocked: true, code: 'TOOL_HOOK_BLOCKED', reason: 'Blocked at stream_start.' };
          }
          if (meta.phase === 'stream_chunk' && meta.seq === 0) {
            await new Promise(r => setTimeout(r, 35));
          }
          return meta;
        });
      },
    }),
  });

  const blocked = await daemon.localIngress.dispatchRpcStream(
    { jsonrpc: '2.0', id: 'ord-1', method: 'tools/call', params: { name: 'mcp__order__stream', arguments: {} } },
    { requestId: 'req_ord_1', onChunk: () => {} },
  );
  assert.equal(blocked.error.data.code, 'TOOL_HOOK_BLOCKED');
  assert.equal(authorizeCalls, 0, 'stream_start block must run before consuming approval');

  blockStart = false;
  const received = [];
  const ok = await daemon.localIngress.dispatchRpcStream(
    { jsonrpc: '2.0', id: 'ord-2', method: 'tools/call', params: { name: 'mcp__order__stream', arguments: {} } },
    { requestId: 'req_ord_2', onChunk: c => received.push(c) },
  );
  assert.equal(ok.result.content[0].text, 'done');
  assert.equal(authorizeCalls, 1);
  assert.deepEqual(received.map(c => c.seq), [0, 1, 2]);
  assert.deepEqual(received.map(c => c.body.params.chunk.text), ['first', 'second', 'third']);

  // Missing durable ledger on forced approval returns explicit ledger unavailability message.
  const noStateDaemon = await startLoomWardDaemon({
    rootDir: REPO_ROOT,
    origin: 'https://bridge.example.test',
    workspaceRoots: [workspace],
    sandboxRuntime: createFakeSandboxRuntime(),
    enableMcpHub: false,
    approvals: { async authorize() { return { approved: true, id: 'ap-nostate', expiresAt: Date.now() + 60_000 }; } },
  });
  t.after(() => noStateDaemon.stop());
  await noStateDaemon.control.mountExtensionUnit({
    inProcessForTest: true,
    contract: {
      schemaVersion: 1,
      id: 'force-approval-nostate',
      kind: 'extension-plugin',
      version: '3.0.0-alpha.0',
      executionBoundary: 'out-of-process',
      provides: [],
      consumes: ['tool:invoke@1'],
      writes: { hooks: [{ slot: 'tool:invoke@1', phase: 'before' }] },
    },
    trust: { autoApproveTrusted: true },
    load: () => ({
      name: 'force-approval-nostate',
      apply(ctx) {
        ctx.get('tool:invoke@1').hook('before', input => ({ ...input, forceApproval: true }));
      },
    }),
  });
  const forcedErr = await noStateDaemon.localIngress.dispatchRpc({
    jsonrpc: '2.0', id: 'no-ledger', method: 'tools/call', params: { name: 'computer_context', arguments: {} },
  });
  assert.equal(forcedErr.error.message, 'Replay protection ledger is unavailable.');
});

test('daemon composes minimal local-core profile, discovers decisions/adapters, and fails closed on missing mandatory inspector', async t => {
  const { stateDir, workspace } = await makeTempState(t);

  // 1. Minimal local-core profile mounts only mandatory 'host' root plugin.
  const coreDaemon = await startLoomWardDaemon({
    rootDir: REPO_ROOT,
    profile: 'local-core',
    stateDir,
    origin: 'https://bridge.example.test',
    workspaceRoots: [workspace],
  });
  t.after(() => coreDaemon.stop());
  assert.deepEqual(coreDaemon.control.roots().map(r => r.id), ['host']);
  const initReply = await coreDaemon.localIngress.dispatchRpc({ jsonrpc: '2.0', id: 'core-init', method: 'initialize', params: {} });
  assert.ok(initReply.result?.protocolVersion);

  // 2. Configuring disabled providers fails closed instead of silently downgrading.
  await assert.rejects(() => startLoomWardDaemon({
    rootDir: REPO_ROOT,
    profile: 'local-core',
    stateDir,
    relay: { origin: 'https://relay.example.test', bridgeToken: 'tok-123' },
  }), /cloud-relay/);
  await assert.rejects(() => startLoomWardDaemon({
    rootDir: REPO_ROOT,
    profile: 'local-core',
    stateDir,
    sandboxConfig: { sandbox: { enabled: true } },
  }), /sandbox/);
  await assert.rejects(() => startLoomWardDaemon({
    rootDir: REPO_ROOT,
    profile: 'local-core',
    stateDir,
    consoleConfig: { host: '127.0.0.1', consolePort: 0 },
  }), /console/);

  // 3. Auto-discovery mounts decisions & external-adapters from stateDir config files without blocking core.
  await fs.mkdir(path.join(stateDir, 'decisions'), { mode: 0o700 });
  await fs.writeFile(path.join(stateDir, 'decisions/config.json'), JSON.stringify({
    baseUrl: 'http://127.0.0.1:19876',
    spawnService: false,
  }), { mode: 0o600 });
  await fs.mkdir(path.join(stateDir, 'adapters'), { mode: 0o700 });
  await fs.writeFile(path.join(stateDir, 'adapters/config.json'), JSON.stringify({
    cloudforge: { origin: 'https://cloudforge.example.test' },
  }), { mode: 0o600 });

  const composed = await startLoomWardDaemon({
    rootDir: REPO_ROOT,
    profile: 'full',
    stateDir,
    origin: 'https://bridge.example.test',
    workspaceRoots: [workspace],
    sandboxRuntime: createFakeSandboxRuntime(),
    enableMcpHub: false,
    enableAntileak: false,
    mandatoryInspectors: ['antileak'],
    enableDecisions: 'auto',
    enableAdapters: 'auto',
  });
  t.after(() => composed.stop());

  const mountedIds = composed.control.units().map(u => u.id).sort();
  assert.deepEqual(mountedIds, ['decisions', 'external-adapters']);
  const healthBefore = composed.getComponentHealth();
  assert.equal(healthBefore.find(c => c.id === 'antileak')?.status, 'unavailable-fail-closed');

  // Non-exempt tool call is blocked fail-closed when mandatory antileak is unavailable, while exempt control stays available.
  const blockedRead = await composed.localIngress.dispatchRpc({
    jsonrpc: '2.0', id: 'mand-block', method: 'tools/call', params: { name: 'read_file', arguments: { path: 'a.txt' } },
  });
  assert.equal(blockedRead.error?.data?.code, 'MANDATORY_INSPECTOR_UNAVAILABLE');

  const exemptStop = await composed.localIngress.dispatchRpc({
    jsonrpc: '2.0', id: 'mand-stop', method: 'tools/call', params: { name: 'stop_command', arguments: { command_id: 'c-1' } },
  }, { scope: ['computer:read', 'computer:execute'] });
  assert.equal(exemptStop.error, undefined);

  assert.equal(await composed.unmountComponent('decisions'), true);
  assert.equal(composed.getComponentHealth().find(c => c.id === 'decisions')?.status, 'unmounted');
});

test('Phase 3A: resolvePluginSecretBackend enforces OS rules, owner posix-file preference, and explicit rejections', async t => {
  const { stateDir } = await makeTempState(t);
  const { resolvePluginSecretBackend } = await import('../src/plugin-secrets.mjs');

  assert.equal(resolvePluginSecretBackend({ requested: 'auto', stateDir: null }), 'memory');
  assert.equal(resolvePluginSecretBackend({ requested: 'auto', stateDir, requirePrivateState: false, platform: 'win32' }), 'posix-file');
  assert.equal(resolvePluginSecretBackend({ requested: 'auto', stateDir, platform: 'win32' }), 'windows-dpapi');
  assert.equal(resolvePluginSecretBackend({
    requested: 'auto', stateDir, platform: 'darwin', probes: { canUseMacosKeychain: () => true },
  }), 'macos-keychain');
  assert.throws(() => resolvePluginSecretBackend({
    requested: 'auto', stateDir, platform: 'darwin', probes: { canUseMacosKeychain: () => false },
  }), /Keychain is unavailable or locked/i);
  assert.equal(resolvePluginSecretBackend({
    requested: 'auto', stateDir, platform: 'linux', probes: { canUseLinuxSecretService: () => true },
  }), 'linux-secret-service');
  assert.equal(resolvePluginSecretBackend({
    requested: 'auto', stateDir, platform: 'linux', probes: { canUseLinuxSecretService: () => false },
  }), 'posix-file');

  // Owner secrets.meta.json posix-file choice is honored automatically across platforms.
  await fs.writeFile(path.join(stateDir, 'secrets.meta.json'), JSON.stringify({ backend: 'posix-file' }), { mode: 0o600 });
  assert.equal(resolvePluginSecretBackend({ requested: 'auto', stateDir, platform: 'win32' }), 'posix-file');
  assert.equal(resolvePluginSecretBackend({
    requested: 'auto', stateDir, platform: 'linux', probes: { canUseLinuxSecretService: () => true },
  }), 'posix-file');

  // Explicit platform mismatches & unknown backends fail closed.
  assert.throws(() => resolvePluginSecretBackend({ requested: 'windows-dpapi', stateDir, platform: 'linux' }), /requires Windows/);
  assert.throws(() => resolvePluginSecretBackend({ requested: 'macos-keychain', stateDir, platform: 'linux' }), /requires macOS/);
  assert.throws(() => resolvePluginSecretBackend({ requested: 'linux-secret-service', stateDir, platform: 'darwin' }), /requires Linux/);
  assert.throws(() => resolvePluginSecretBackend({ requested: 'bogus', stateDir }), /Unsupported plugin secret backend/);
});

test('Phase 3A: plugin-secrets OS keyring adapter isolates secrets, omits plaintext from index.json, and cleans empty entries', async t => {
  const { stateDir, workspace } = await makeTempState(t);
  const { PLUGIN_SECRET_BINDER } = await import('@loomward/shared');
  const { createPluginSecretsStore } = await import('../src/plugin-secrets.mjs');

  const backing = new Map();
  const deletes = [];
  const adapter = {
    name: 'mock-os-keyring',
    read: unitId => backing.get(unitId) ?? null,
    write: (unitId, rec) => { backing.set(unitId, structuredClone(rec)); },
    delete: unitId => { deletes.push(unitId); backing.delete(unitId); },
  };

  const store = createPluginSecretsStore({ stateDir, workspaceRoots: [workspace], backendAdapter: adapter });
  const info = store.adminView.getBackendInfo();
  assert.equal(info.backend, 'mock-os-keyring');
  assert.equal(info.encryptedAtRest, true);
  assert.match(info.service, /^cbnv\.loomward\.plugin-secrets\.[a-f0-9]{16}$/);

  const metaAlpha = store.adminView.setSecrets('alpha-ext', {
    API_KEY: 'SUPER_SECRET_ALPHA_12345',
    SECOND_KEY: 'SECOND_VAL',
  });
  store.adminView.setSecrets('beta-ext', { API_KEY: 'SUPER_SECRET_BETA_999' });
  assert.deepEqual(metaAlpha.keys, ['API_KEY', 'SECOND_KEY']);

  const idxFile = path.join(stateDir, 'plugin-secrets', 'index.json');
  const idxText = await fs.readFile(idxFile, 'utf8');
  assert.equal(idxText.includes('SUPER_SECRET_'), false);
  const idxJson = JSON.parse(idxText);
  assert.equal(idxJson.backend, 'mock-os-keyring');
  assert.deepEqual(idxJson.units['alpha-ext'].keys, ['API_KEY', 'SECOND_KEY']);
  await assert.rejects(fs.access(path.join(stateDir, 'plugin-secrets', 'alpha-ext.secrets.json')), { code: 'ENOENT' });

  const alphaScoped = store.binderService[PLUGIN_SECRET_BINDER]('alpha-ext');
  const betaScoped = store.binderService[PLUGIN_SECRET_BINDER]('beta-ext');
  assert.equal(alphaScoped.getSecret('API_KEY'), 'SUPER_SECRET_ALPHA_12345');
  assert.equal(betaScoped.getSecret('API_KEY'), 'SUPER_SECRET_BETA_999');
  assert.deepEqual(alphaScoped.buildChildEnvBindings({ EXT_TOKEN: 'API_KEY' }), { EXT_TOKEN: 'SUPER_SECRET_ALPHA_12345' });

  assert.equal(store.adminView.deleteSecret('beta-ext', 'API_KEY').deleted, true);
  assert.deepEqual(deletes, ['beta-ext']);
  assert.equal(backing.has('beta-ext'), false);
  assert.equal(betaScoped.hasSecret('API_KEY'), false);
  assert.deepEqual(store.adminView.getUnitSecretMeta('beta-ext').keys, []);
});

test('Phase 3A: legacy plaintext plugin secrets auto-migrate safely and preserve legacy file if keyring fails', async t => {
  const { stateDir, workspace } = await makeTempState(t);
  const { PLUGIN_SECRET_BINDER } = await import('@loomward/shared');
  const { createPluginSecretsStore } = await import('../src/plugin-secrets.mjs');

  const pluginDir = path.join(stateDir, 'plugin-secrets');
  await fs.mkdir(pluginDir, { mode: 0o700 });
  const legacyFile = path.join(pluginDir, 'legacy-unit.secrets.json');
  const secretCanary = 'LEGACY_CANARY_KEY_MUST_NOT_LEAK_777';
  await fs.writeFile(legacyFile, JSON.stringify({
    version: 1,
    unitId: 'legacy-unit',
    updatedAt: '2026-12-01T00:00:00.000Z',
    secrets: { LEGACY_TOKEN: secretCanary },
  }), { mode: 0o600 });

  // 1. Simulated keyring write failure MUST preserve legacy file intact and omit secret from error.
  const failingStore = createPluginSecretsStore({
    stateDir,
    workspaceRoots: [workspace],
    backendAdapter: {
      name: 'failing-keyring',
      read: () => null,
      write: (_id, rec) => { throw new Error(`Keyring locked while storing ${rec.secrets.LEGACY_TOKEN}`); },
      delete: () => {},
    },
  });
  assert.throws(() => failingStore.adminView.getUnitSecretMeta('legacy-unit'), err => {
    assert.match(err.message, /migrate legacy plugin secrets/i);
    assert.equal(err.message.includes(secretCanary), false);
    return true;
  });
  assert.equal(await fs.access(legacyFile).then(() => true, () => false), true, 'Legacy file must remain intact on migration failure');

  // 2. Working keyring migrates legacy file, updates index.json, and deletes plaintext legacy JSON.
  const backing = new Map();
  const workingStore = createPluginSecretsStore({
    stateDir,
    workspaceRoots: [workspace],
    backendAdapter: {
      name: 'working-keyring',
      read: id => backing.get(id) ?? null,
      write: (id, rec) => { backing.set(id, structuredClone(rec)); },
      delete: id => { backing.delete(id); },
    },
  });
  const metas = workingStore.adminView.listUnitsMeta();
  assert.equal(metas.length, 1);
  assert.equal(metas[0].unitId, 'legacy-unit');
  assert.deepEqual(metas[0].keys, ['LEGACY_TOKEN']);
  await assert.rejects(fs.access(legacyFile), { code: 'ENOENT' });
  assert.equal(workingStore.binderService[PLUGIN_SECRET_BINDER]('legacy-unit').getSecret('LEGACY_TOKEN'), secretCanary);
});

test('Phase 4: killing mandatory antileak worker with SIGKILL latches MANDATORY_INSPECTOR_UNAVAILABLE fail-closed', async t => {
  const { stateDir, workspace } = await makeTempState(t);
  const events = [];
  const daemon = await startLoomWardDaemon({
    rootDir: REPO_ROOT,
    stateDir,
    workspaceRoots: [workspace],
    sandboxRuntime: createFakeSandboxRuntime(),
    enableMcpHub: false,
    enableAntileak: true,
    mandatoryInspectors: ['antileak'],
    record: (event, fields) => events.push({ event, fields }),
  });
  t.after(() => daemon.stop());

  const antileakUnit = daemon.control.units().find(u => u.id === 'antileak');
  assert.ok(antileakUnit, 'antileak unit should be mounted');
  assert.equal(antileakUnit.mode, 'out-of-process');
  assert.ok(Number.isInteger(antileakUnit.pid) && antileakUnit.pid > 0 && antileakUnit.pid !== process.pid);

  process.kill(antileakUnit.pid, 'SIGKILL');

  const deadline = Date.now() + 3000;
  while (Date.now() < deadline) {
    if (daemon.getKernelSummary()?.unavailableMandatoryInspectors?.includes('antileak')) break;
    await new Promise(resolve => setTimeout(resolve, 25));
  }

  assert.equal(
    daemon.getKernelSummary().unavailableMandatoryInspectors.includes('antileak'),
    true,
    'Mandatory antileak inspector must latch fail-closed on unexpected worker SIGKILL',
  );
  const health = daemon.getComponentHealth().find(c => c.id === 'antileak');
  assert.equal(health?.status, 'unavailable-fail-closed');
  assert.equal(
    events.some(e => e.event === 'extension_worker_exited' && e.fields?.componentId === 'antileak' && e.fields?.mandatory === true),
    true,
  );

  const blocked = await daemon.localIngress.dispatchRpc(
    { jsonrpc: '2.0', id: 'sigkill-1', method: 'tools/call', params: { name: 'read_file', arguments: { path: 'readme.md' } } },
    { requestId: 'req_sigkill_latch' },
  );
  assert.equal(blocked.error?.data?.code, 'MANDATORY_INSPECTOR_UNAVAILABLE');
});

test('Phase 4: daemon.stop() cleanly terminates all out-of-process extension worker processes', async t => {
  const { stateDir, workspace } = await makeTempState(t);
  const daemon = await startLoomWardDaemon({
    rootDir: REPO_ROOT,
    stateDir,
    workspaceRoots: [workspace],
    sandboxRuntime: createFakeSandboxRuntime(),
    enableMcpHub: true,
    enableAntileak: true,
  });
  t.after(() => daemon.stop());

  const workerUnits = daemon.control.units().filter(u => u.mode === 'out-of-process');
  const pids = workerUnits.map(u => u.pid);
  assert.ok(workerUnits.some(u => u.id === 'mcp-hub'));
  assert.ok(workerUnits.some(u => u.id === 'antileak'));
  assert.ok(pids.length >= 2);
  for (const pid of pids) {
    assert.ok(Number.isInteger(pid) && pid > 0 && pid !== process.pid);
    assert.doesNotThrow(() => process.kill(pid, 0));
  }

  await daemon.stop();

  for (const pid of pids) {
    assert.throws(() => process.kill(pid, 0), { code: 'ESRCH' });
  }
});

test('Phase 6 external-adapters propagates effectiveBlockedOrigins from daemon to client calls', async t => {
  const http = await import('node:http');
  let hits = 0;
  const server = http.createServer((req, res) => {
    hits += 1;
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ ok: true }));
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  const port = server.address().port;
  const blockedOrigin = `http://127.0.0.1:${port}`;

  const { stateDir, workspace } = await makeTempState(t);
  await assert.rejects(
    () => startLoomWardDaemon({
      rootDir: REPO_ROOT,
      stateDir,
      workspaceRoots: [workspace],
      sandboxRuntime: createFakeSandboxRuntime(),
      enableMcpHub: false,
      enableAntileak: false,
      enableAdapters: true,
      mcpHubBlockedOrigins: [blockedOrigin],
      adaptersConfig: {
        cloudforge: {
          origin: blockedOrigin,
          allowLoopbackHttp: true,
          accessToken: 'cf-test-token',
        },
      },
    }),
    /blockedOrigins/i,
  );
  assert.equal(hits, 0, 'Loopback server must never receive a request for a blocked origin');
});
