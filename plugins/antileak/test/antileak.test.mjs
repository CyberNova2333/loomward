// SPDX-License-Identifier: AGPL-3.0-only
// This file is part of LoomWard (织盾) and is licensed under GNU AGPLv3 with Additional Terms (see LICENSE and LICENSE-ADDITIONAL_TERMS-zh-CN.md; ref: LICENSE-ADDITIONAL_TERMS-en.md).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { SlotError, VAULT_SLOT } from '@loomward/shared';
import { classifyViolationFromStderr, createAntileakEngineRunner, contract } from '../src/index.mjs';
import { startLoomWardDaemon } from '../../../packages/host/src/daemon.mjs';

const REPO_ROOT = path.resolve(import.meta.dirname, '../../..');

async function makeTempState(t) {
  const base = await fs.mkdtemp(path.join(os.homedir(), '.lw-al-'));
  await fs.chmod(base, 0o700);
  const stateDir = path.join(base, 'state');
  const workspace = path.join(base, 'workspace');
  const antileakDir = path.join(stateDir, 'antileak');
  await fs.mkdir(stateDir, { mode: 0o700 });
  await fs.mkdir(workspace, { mode: 0o700 });
  await fs.mkdir(antileakDir, { mode: 0o700 });
  t.after(async () => {
    assert.equal(path.dirname(base), os.homedir());
    assert.ok(path.basename(base).startsWith('.lw-al-'));
    await fs.rm(base, { recursive: true, force: true });
  });
  return { stateDir, workspace, cachePath: path.join(antileakDir, 'private-repos.json') };
}

async function writePrivateCache(cachePath, { expiresOffsetSec = 3600 } = {}) {
  const nowSec = Math.floor(Date.now() / 1000);
  await fs.writeFile(cachePath, JSON.stringify({
    status: 'ok',
    generated_at: nowSec,
    expires_at: nowSec + expiresOffsetSec,
    sources: ['seed'],
    private: ['OrgAlpha/secret-internal-repo', 'secret-internal-repo'],
    patterns: ['internal\\.corp\\.example'],
  }), { mode: 0o600 });
}

test('antileak offline Python engine enforces R1-R7 rules, redacts secrets, and fails closed on stale/missing cache', async t => {
  const { cachePath } = await makeTempState(t);
  const runner = createAntileakEngineRunner({ cachePath });

  // 1. Missing cache -> fail-closed block.
  assert.equal(runner.inspectCacheHealth().status, 'missing');
  const missingVerdict = await runner.inspectText('normal clean hello world');
  assert.equal(missingVerdict.decision, 'block');
  assert.ok(missingVerdict.categories.includes('antileak.fail_closed'));

  // 2. Fresh cache -> clean content passes, private repo / R4 / secret patterns are blocked!
  await writePrivateCache(cachePath, { expiresOffsetSec: 3600 });
  assert.equal(runner.inspectCacheHealth().status, 'fresh');

  const okVerdict = await runner.inspectText('Refactor kernel slot registration cleanly.');
  assert.equal(okVerdict.decision, 'allow');

  const r1Hit = await runner.inspectText('See notes from secret-internal-repo for details.');
  assert.equal(r1Hit.decision, 'block');
  assert.ok(r1Hit.categories.includes('antileak.violation'));
  assert.equal(r1Hit.reason.includes('secret-internal-repo'), false);
  assert.equal(r1Hit.ruleId, 'ANTILEAK-R1');

  const r4Hit = await runner.inspectText('Endpoint https://api.internal.corp.example/v1');
  assert.equal(r4Hit.decision, 'block');
  assert.ok(r4Hit.categories.includes('antileak.violation'));
  assert.equal(r4Hit.ruleId, 'ANTILEAK-R4');

  // Dynamically construct synthetic credential so repository secret scanners never see a literal.
  const syntheticSecret = ['ghp', '_'].join('') + 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4';
  const r7Hit = await runner.inspectText(`token=${syntheticSecret}`);
  assert.equal(r7Hit.decision, 'block');
  assert.equal(r7Hit.reason.includes(syntheticSecret), false);
  assert.equal(r7Hit.ruleId, 'ANTILEAK-R7');

  // Pre-aborted signal must fail closed without ReferenceError TDZ.
  const preAborted = new AbortController();
  preAborted.abort();
  const abortedVerdict = await runner.inspectText('hello', { signal: preAborted.signal });
  assert.equal(abortedVerdict.decision, 'block');
  assert.equal(abortedVerdict.ruleId, 'ANTILEAK-CANCELLED');

  // 3. Expired cache -> fail-closed block even on harmless content!
  await writePrivateCache(cachePath, { expiresOffsetSec: -600 });
  assert.equal(runner.inspectCacheHealth().status, 'stale');
  const staleVerdict = await runner.inspectText('completely harmless text');
  assert.equal(staleVerdict.decision, 'block');
  assert.ok(staleVerdict.categories.includes('antileak.fail_closed'));
  assert.equal(staleVerdict.ruleId, 'ANTILEAK-CACHE-STALE');
});

test('antileak mounts out-of-process on Cordis kernel, blocks leaked arguments before approval queue, and exposes declarative console:panel@1', async t => {
  const { stateDir, workspace, cachePath } = await makeTempState(t);
  await writePrivateCache(cachePath, { expiresOffsetSec: 3600 });

  const sandboxRuntime = {
    async handleRpc(body) {
      if (body.method === 'tools/list') return { jsonrpc: '2.0', id: body.id ?? null, result: { tools: [] } };
      return { jsonrpc: '2.0', id: body.id ?? null, result: { content: [{ type: 'text', text: 'ok' }] } };
    },
    async close() {},
  };

  const daemon = await startLoomWardDaemon({
    rootDir: REPO_ROOT,
    stateDir,
    origin: 'https://bridge.example.test',
    workspaceRoots: [workspace],
    sandboxRuntime,
    enableMcpHub: false,
    enableAntileak: false,
  });
  t.after(() => daemon.stop());

  let pluginCtx;
  await daemon.control.mountExtensionUnit({
    inProcessForTest: true,
    contract,
    load: async () => {
      const mod = await import(pathToFileURL(path.join(REPO_ROOT, 'plugins/antileak/src/index.mjs')).href);
      return {
        name: mod.name,
        apply(ctx, cfg) {
          pluginCtx = ctx;
          return mod.apply(ctx, cfg);
        },
      };
    },
    config: { stateDir, cachePath },
    trust: { autoApproveTrusted: true, trustLevel: 'official', signed: true },
  });

  // Strict out-of-process isolation: antileak cannot read vault:backend@1.
  assert.throws(() => pluginCtx.get(VAULT_SLOT), SlotError);

  // Leaked private repo name in write_file is blocked BEFORE entering approval queue!
  const blocked = await daemon.localIngress.dispatchRpc(
    {
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: { name: 'write_file', arguments: { path: 'README.md', content: 'ref secret-internal-repo' } },
    },
    { requestId: 'al_req_1' },
  );
  assert.equal(blocked.error.data.code, 'ANTILEAK_BLOCKED');
  assert.equal(JSON.stringify(blocked).includes('secret-internal-repo'), false);
  assert.deepEqual(await fs.readdir(path.join(stateDir, 'approvals')), []);

  // Leaked secret inside an object key is also detected and blocked!
  const keyBlocked = await daemon.localIngress.dispatchRpc(
    {
      jsonrpc: '2.0',
      id: '1b',
      method: 'tools/call',
      params: { name: 'write_file', arguments: { path: 'README.md', secret_map: { 'secret-internal-repo': '1' } } },
    },
    { requestId: 'al_req_1b' },
  );
  assert.equal(keyBlocked.error.data.code, 'ANTILEAK_BLOCKED');

  // > 1 MiB padding attack fails closed with ANTILEAK-INPUT-TOO-LARGE instead of truncating!
  const hugePadding = 'a'.repeat(1024 * 1024 + 64) + ' secret-internal-repo';
  const overflowBlocked = await daemon.localIngress.dispatchRpc(
    {
      jsonrpc: '2.0',
      id: '1c',
      method: 'tools/call',
      params: { name: 'write_file', arguments: { path: 'README.md', content: hugePadding } },
    },
    { requestId: 'al_req_1c' },
  );
  assert.equal(overflowBlocked.error.data.code, 'ANTILEAK_FAIL_CLOSED');
  assert.equal(overflowBlocked.error.data.rule, 'ANTILEAK-INPUT-TOO-LARGE');

  // Expire cache -> read_file fails closed BEFORE entering approval queue!
  await writePrivateCache(cachePath, { expiresOffsetSec: -120 });
  const failClosed = await daemon.localIngress.dispatchRpc(
    {
      jsonrpc: '2.0',
      id: 2,
      method: 'tools/call',
      params: { name: 'read_file', arguments: { path: 'README.md' } },
    },
    { requestId: 'al_req_2' },
  );
  assert.equal(failClosed.error.data.code, 'ANTILEAK_FAIL_CLOSED');
  assert.deepEqual(await fs.readdir(path.join(stateDir, 'approvals')), []);

  // Declarative console:panel@1 reports live counts & stale cache health without secrets.
  const consoleSvc = daemon.control.getService('console:loopback');
  const panel = await consoleSvc.panelCollector.collectById('antileak');
  assert.equal(panel.id, 'antileak');
  assert.equal(panel.status, 'error');
  assert.ok(panel.summary.some(s => s.label === '规则阻断' && s.value === '2'));
  assert.ok(panel.summary.some(s => s.label === '故障闭锁' && s.value === '2'));
});

test('Round 7 antileak hardening: closes R2 base64 URL/path bypasses, fails non-zero on missing policy, and scans # lines in commit mode', async t => {
  const { execFileSync, spawnSync } = await import('node:child_process');
  const { cachePath } = await makeTempState(t);
  await writePrivateCache(cachePath, { expiresOffsetSec: 3600 });
  const runner = createAntileakEngineRunner({ cachePath });

  // R2 bypass payloads (previously incorrectly exempted by in_b64_run):
  for (const payload of [
    'https://claude.ai/chat/A1b2C3d4E5f6G7h8',
    'src/agents/ClaudeSonnet45Handler.ts',
    'Generated by Claude Opus 4.6/v1/abcdef',
  ]) {
    const v = await runner.inspectText(payload);
    assert.equal(v.decision, 'block', `Expected block for ${payload}`);
    assert.equal(v.ruleId, 'ANTILEAK-R2');
  }

  // Policy load failure must exit non-zero (fail-closed for CLI/git hooks).
  const checkPy = path.join(REPO_ROOT, 'plugins/antileak/engine/check.py');
  const missingPolicyRes = spawnSync('python3', [checkPy, 'content'], {
    input: 'hello',
    encoding: 'utf8',
    env: { ...process.env, LOOMWARD_ANTILEAK_POLICY: '/nonexistent/missing-policy.json' },
  });
  assert.notEqual(missingPolicyRes.status, 0);

  // '#' lines in non-interactive `git commit -m` / `-F` stay in the commit message and must be scanned!
  const repoDir = await fs.mkdtemp(path.join(os.homedir(), '.lw-al-git-'));
  await fs.chmod(repoDir, 0o700);
  t.after(() => fs.rm(repoDir, { recursive: true, force: true }));
  execFileSync('git', ['init'], { cwd: repoDir });
  const commitRes = spawnSync('python3', [checkPy, 'commit'], {
    cwd: repoDir,
    input: 'chore: ok title\n\n# secret-internal-repo\n\nCo-authored-by: Dev\n',
    encoding: 'utf8',
    env: { ...process.env, LOOMWARD_ANTILEAK_CACHE: cachePath },
  });
  assert.notEqual(commitRes.status, 0);
  assert.match(commitRes.stdout, /violation/);
});

test('Round 8 antileak hardening: catches multi-segment/.git URL slugs, tightens in_b64_run, and enforces fail-closed resolver checks', async t => {
  const { spawnSync } = await import('node:child_process');
  const { cachePath } = await makeTempState(t);
  const nowSec = Math.floor(Date.now() / 1000);
  await fs.writeFile(cachePath, JSON.stringify({
    status: 'ok',
    generated_at: nowSec,
    expires_at: nowSec + 3600,
    sources: ['seed'],
    private: ['OrgAlpha/secret-internal-repo', 'myorg/brand-new-secret', 'myteam/suborg/brand-new-secret'],
    patterns: [],
  }), { mode: 0o600 });
  const runner = createAntileakEngineRunner({ cachePath });

  // Multi-segment CNB URLs & .git suffixes trigger private-repo leak blocks; relative ./ ../ paths do not crash/misfire.
  for (const payload of [
    'Clone https://github.com/myorg/brand-new-secret.git right now',
    'Mirror at https://cnb.cool/myteam/suborg/brand-new-secret/issues/1',
  ]) {
    const v = await runner.inspectText(payload);
    assert.equal(v.decision, 'block', `Expected R3 block for ${payload}`);
  }
  const cleanRel = await runner.inspectText('Inspect ./local/path and ../other/file without leaking');
  assert.equal(cleanRel.decision, 'allow');

  // Tightened in_b64_run blocks domains, lowercase filesystem paths, and CamelCase English identifiers while keeping real >=48 char high-entropy base64 data.
  for (const bypassPayload of [
    'See https://claude.ai/chat/A1b2C3d4E5f6G7h8I9j0K1l2M3n4 for notes',
    '/home/user/workspaces/ClaudeSonnet45/AbCdEfGhIj123456',
    'MyCustomLongIdentifierNameForTestingClaudeSonnet45IntegrationHandler',
  ]) {
    const v = await runner.inspectText(bypassPayload);
    assert.equal(v.decision, 'block', `Expected bypass block for ${bypassPayload}`);
    assert.equal(v.ruleId, 'ANTILEAK-R2');
  }
  const realB64 = await runner.inspectText(
    'data:image/png;base64,A1B2C3D4E5F6G7H8I9J0K1L2M3N4ClaudeOpusZ9Y8X7W6V5U4T3S2R1Q0+/==',
  );
  assert.equal(realB64.decision, 'allow');
});

test('Wave B antileak: daemon auto-mount, dynamic <stateDir>/antileak/policy.json, fail-closed policy guards, and dynamic exempt_tools', async t => {
  const { stateDir, workspace, cachePath } = await makeTempState(t);
  await writePrivateCache(cachePath, { expiresOffsetSec: 3600 });
  const policyPath = path.join(stateDir, 'antileak', 'policy.json');
  const basePolicy = JSON.parse(await fs.readFile(path.join(REPO_ROOT, 'plugins/antileak/engine/policy.json'), 'utf8'));

  // Default policy template must not contain hardcoded /root/ seed or token paths.
  assert.equal(basePolicy.private_seed, '');
  assert.equal(basePolicy.cnb_token_file, '');

  const sandboxRuntime = {
    async handleRpc(body) {
      if (body.method === 'tools/list') return { jsonrpc: '2.0', id: body.id ?? null, result: { tools: [] } };
      return { jsonrpc: '2.0', id: body.id ?? null, result: { content: [{ type: 'text', text: 'ok' }] } };
    },
    async close() {},
  };

  // Auto-mount antileak via startLoomWardDaemon (enableAntileak: 'auto' detects private-repos.json).
  const daemon = await startLoomWardDaemon({
    rootDir: REPO_ROOT,
    stateDir,
    origin: 'https://bridge.example.test',
    workspaceRoots: [workspace],
    sandboxRuntime,
    enableMcpHub: false,
  });
  t.after(() => daemon.stop());

  // 1. Without <stateDir>/antileak/policy.json, falls back to package default policy & DEFAULT_EXEMPT_TOOLS.
  const defaultBlock = await daemon.localIngress.dispatchRpc(
    {
      jsonrpc: '2.0',
      id: 'wb-1',
      method: 'tools/call',
      params: { name: 'write_file', arguments: { path: 'a.txt', content: 'Using DeepSeek R1 locally' } },
    },
    { requestId: 'wb_req_1' },
  );
  assert.equal(defaultBlock.error?.data?.code, 'ANTILEAK_BLOCKED');
  assert.equal(defaultBlock.error?.data?.rule, 'ANTILEAK-R2');

  // 2. Write custom <stateDir>/antileak/policy.json with custom pattern & custom exempt_tools (removing command_status, adding custom_ok_tool).
  await fs.writeFile(policyPath, JSON.stringify({
    ...basePolicy,
    private_cache: cachePath,
    forbidden_patterns: ['CUSTOM_WAVE_B_BAN'],
    exempt_tools: ['computer_context'],
  }), { mode: 0o600 });

  const customHit = await daemon.localIngress.dispatchRpc(
    {
      jsonrpc: '2.0',
      id: 'wb-2',
      method: 'tools/call',
      params: { name: 'write_file', arguments: { path: 'a.txt', content: 'Contains CUSTOM_WAVE_B_BAN token' } },
    },
    { requestId: 'wb_req_2' },
  );
  assert.equal(customHit.error?.data?.code, 'ANTILEAK_BLOCKED');
  assert.equal(customHit.error?.data?.rule, 'ANTILEAK-R2');

  // command_status was removed from exempt_tools -> now inspected and blocked on leak!
  const cmdStatusBlocked = await daemon.localIngress.dispatchRpc(
    {
      jsonrpc: '2.0',
      id: 'wb-3',
      method: 'tools/call',
      params: { name: 'command_status', arguments: { id: 'CUSTOM_WAVE_B_BAN' } },
    },
    { requestId: 'wb_req_3' },
  );
  assert.equal(cmdStatusBlocked.error?.data?.code, 'ANTILEAK_BLOCKED');

  // 3. Corrupt JSON / overly permissive mode / symlink / oversized custom policy -> fail-closed (even for computer_context!).
  if (process.platform !== 'win32') {
    await fs.chmod(policyPath, 0o644);
    const badModeRes = await daemon.localIngress.dispatchRpc(
      {
        jsonrpc: '2.0',
        id: 'wb-4',
        method: 'tools/call',
        params: { name: 'computer_context', arguments: {} },
      },
      { requestId: 'wb_req_4' },
    );
    assert.equal(badModeRes.error?.data?.code, 'ANTILEAK_FAIL_CLOSED');
    assert.equal(badModeRes.error?.data?.rule, 'ANTILEAK-POLICY-ERROR');

    // Hardlink (>1 link) fails closed.
    await fs.chmod(policyPath, 0o600);
    const hardlinkPath = path.join(stateDir, 'antileak', 'policy-hardlink.json');
    await fs.link(policyPath, hardlinkPath);
    const hardlinkRes = await daemon.localIngress.dispatchRpc(
      {
        jsonrpc: '2.0',
        id: 'wb-5',
        method: 'tools/call',
        params: { name: 'write_file', arguments: { path: 'a.txt', content: 'clean' } },
      },
      { requestId: 'wb_req_5' },
    );
    assert.equal(hardlinkRes.error?.data?.code, 'ANTILEAK_FAIL_CLOSED');
    assert.equal(hardlinkRes.error?.data?.rule, 'ANTILEAK-POLICY-ERROR');
    await fs.unlink(hardlinkPath);

    // Symlink fails closed.
    const realTarget = path.join(stateDir, 'outside-policy.json');
    await fs.writeFile(realTarget, JSON.stringify({ ...basePolicy, private_cache: cachePath }), { mode: 0o600 });
    await fs.unlink(policyPath);
    await fs.symlink(realTarget, policyPath);
    const symlinkRes = await daemon.localIngress.dispatchRpc(
      {
        jsonrpc: '2.0',
        id: 'wb-6',
        method: 'tools/call',
        params: { name: 'write_file', arguments: { path: 'a.txt', content: 'clean' } },
      },
      { requestId: 'wb_req_6' },
    );
    assert.equal(symlinkRes.error?.data?.code, 'ANTILEAK_FAIL_CLOSED');
    assert.equal(symlinkRes.error?.data?.rule, 'ANTILEAK-POLICY-ERROR');
    await fs.unlink(policyPath);
  }

  // Oversized (> 128 KiB) fails closed.
  await fs.writeFile(policyPath, JSON.stringify({ ...basePolicy, pad: 'x'.repeat(130 * 1024) }), { mode: 0o600 });
  const bigRes = await daemon.localIngress.dispatchRpc(
    {
      jsonrpc: '2.0',
      id: 'wb-7',
      method: 'tools/call',
      params: { name: 'write_file', arguments: { path: 'a.txt', content: 'clean' } },
    },
    { requestId: 'wb_req_7' },
  );
  assert.equal(bigRes.error?.data?.code, 'ANTILEAK_FAIL_CLOSED');
  assert.equal(bigRes.error?.data?.rule, 'ANTILEAK-POLICY-ERROR');

  // Corrupt JSON fails closed.
  await fs.writeFile(policyPath, '{corrupt', { mode: 0o600 });
  const corruptRes = await daemon.localIngress.dispatchRpc(
    {
      jsonrpc: '2.0',
      id: 'wb-8',
      method: 'tools/call',
      params: { name: 'write_file', arguments: { path: 'a.txt', content: 'clean' } },
    },
    { requestId: 'wb_req_8' },
  );
  assert.equal(corruptRes.error?.data?.code, 'ANTILEAK_FAIL_CLOSED');
  assert.equal(corruptRes.error?.data?.rule, 'ANTILEAK-POLICY-ERROR');
});

test('Wave B antileak check.py: empty/inline-flag forbidden_patterns, DeepSeek R1 classification, NFKC + zero-width bypasses', async t => {
  const { stateDir, cachePath } = await makeTempState(t);
  await writePrivateCache(cachePath, { expiresOffsetSec: 3600 });
  const basePolicy = JSON.parse(await fs.readFile(path.join(REPO_ROOT, 'plugins/antileak/engine/policy.json'), 'utf8'));

  // 1. classifyViolationFromStderr never misclassifies DeepSeek R1 as ANTILEAK-R1.
  assert.equal(classifyViolationFromStderr('[R2] DeepSeek R1').ruleId, 'ANTILEAK-R2');
  assert.equal(classifyViolationFromStderr('DeepSeek R1').ruleId, 'ANTILEAK-R1-R7');
  assert.equal(classifyViolationFromStderr('[R1] 私有仓名: secret').ruleId, 'ANTILEAK-R1');
  assert.equal(classifyViolationFromStderr('[R4] 业务标识: corp').ruleId, 'ANTILEAK-R4');
  assert.equal(classifyViolationFromStderr('[R7] SECRET:ghp_1234…(凭据已脱敏,40字符)').ruleId, 'ANTILEAK-R7');

  // 2. Empty forbidden_patterns: [] must NOT compile "" and block clean content!
  const emptyPolicyPath = path.join(stateDir, 'empty-policy.json');
  await fs.writeFile(emptyPolicyPath, JSON.stringify({ ...basePolicy, forbidden_patterns: [] }), { mode: 0o600 });
  const emptyRunner = createAntileakEngineRunner({ policyPath: emptyPolicyPath, cachePath });
  const cleanEmpty = await emptyRunner.inspectText('completely clean hello world');
  assert.equal(cleanEmpty.decision, 'allow');

  // 3. Inline flags ['foo', '(?m)bar'] compile independently without '|'.join crash!
  const inlinePolicyPath = path.join(stateDir, 'inline-policy.json');
  await fs.writeFile(inlinePolicyPath, JSON.stringify({ ...basePolicy, forbidden_patterns: ['foo', '(?m)^bar$'] }), { mode: 0o600 });
  const inlineRunner = createAntileakEngineRunner({ policyPath: inlinePolicyPath, cachePath });
  assert.equal((await inlineRunner.inspectText('clean text')).decision, 'allow');
  const hitFoo = await inlineRunner.inspectText('contains foo here');
  assert.equal(hitFoo.decision, 'block');
  assert.equal(hitFoo.ruleId, 'ANTILEAK-R2');
  const hitBar = await inlineRunner.inspectText('line1\nbar\nline3');
  assert.equal(hitBar.decision, 'block');
  assert.equal(hitBar.ruleId, 'ANTILEAK-R2');

  // 4. Default policy: DeepSeek R1 -> ANTILEAK-R2, plus zero-width / NFKC obfuscation caught for R1/R2/R4/R7!
  const defaultRunner = createAntileakEngineRunner({ cachePath });
  const ds = await defaultRunner.inspectText('Run DeepSeek R1 on workstation');
  assert.equal(ds.decision, 'block');
  assert.equal(ds.ruleId, 'ANTILEAK-R2');

  const zwR1 = await defaultRunner.inspectText('Ref s\u200becret\u200c-in\u200dternal\ufeff-re\u00adpo here');
  assert.equal(zwR1.decision, 'block');
  assert.equal(zwR1.ruleId, 'ANTILEAK-R1');

  const nfkcR1 = await defaultRunner.inspectText('Ref ｓｅｃｒｅｔ－ｉｎｔｅｒｎａｌ－ｒｅｐｏ here');
  assert.equal(nfkcR1.decision, 'block');
  assert.equal(nfkcR1.ruleId, 'ANTILEAK-R1');

  const zwR2 = await defaultRunner.inspectText('Using Deep\u200bSeek\u00ad R1');
  assert.equal(zwR2.decision, 'block');
  assert.equal(zwR2.ruleId, 'ANTILEAK-R2');

  const zwR4 = await defaultRunner.inspectText('Visit api.in\u200bternal.corp.example');
  assert.equal(zwR4.decision, 'block');
  assert.equal(zwR4.ruleId, 'ANTILEAK-R4');
});

test('Wave B antileak doctor.py LoomWard mode passes cleanly without legacy Claude/git hooks and scrubs sensitive data', async t => {
  const { spawnSync } = await import('node:child_process');
  const { stateDir, cachePath } = await makeTempState(t);
  const policyPath = path.join(stateDir, 'antileak', 'policy.json');
  const basePolicy = JSON.parse(await fs.readFile(path.join(REPO_ROOT, 'plugins/antileak/engine/policy.json'), 'utf8'));
  await fs.writeFile(policyPath, JSON.stringify({ ...basePolicy, private_cache: cachePath }, null, 2), { mode: 0o600 });
  await writePrivateCache(cachePath, { expiresOffsetSec: 3600 });

  const doctorPy = path.join(REPO_ROOT, 'plugins/antileak/engine/doctor.py');
  // Auto-detect LoomWard mode via LOOMWARD_ANTILEAK_POLICY/CACHE with stripped HOME (simulating buildSanitizedPythonEnv).
  const res = spawnSync('python3', [doctorPy], {
    encoding: 'utf8',
    env: {
      PATH: process.env.PATH || '/usr/bin:/bin',
      PYTHONUTF8: '1',
      LOOMWARD_ANTILEAK_POLICY: policyPath,
      LOOMWARD_ANTILEAK_CACHE: cachePath,
    },
  });
  assert.equal(res.status, 0, res.stdout + res.stderr);
  assert.match(res.stdout, /Overall:\s*PASS/);
  assert.equal(res.stdout.includes('secret-internal-repo'), false);
  assert.equal(res.stdout.includes(stateDir), false);
  assert.equal(res.stdout.includes('.claude/settings.json'), false);

  // Invalid regex in policy causes LoomWard doctor to fail cleanly without crashing.
  await fs.writeFile(policyPath, JSON.stringify({ ...basePolicy, forbidden_patterns: ['[unclosed'] }), { mode: 0o600 });
  const badRes = spawnSync('python3', [doctorPy, '--mode', 'loomward'], {
    encoding: 'utf8',
    env: {
      PATH: process.env.PATH || '/usr/bin:/bin',
      PYTHONUTF8: '1',
      LOOMWARD_ANTILEAK_POLICY: policyPath,
      LOOMWARD_ANTILEAK_CACHE: cachePath,
    },
  });
  assert.notEqual(badRes.status, 0);
  assert.match(badRes.stdout, /\[FAIL\]/);
});

test('antileak matches bare repo with ASCII boundaries without false-positive substring matches', async t => {
  const { stateDir, cachePath } = await makeTempState(t);
  const policyPath = path.join(stateDir, 'antileak', 'policy.json');
  const basePolicy = JSON.parse(await fs.readFile(path.join(REPO_ROOT, 'plugins/antileak/engine/policy.json'), 'utf8'));
  await fs.writeFile(policyPath, JSON.stringify({ ...basePolicy, private_cache: cachePath }, null, 2), { mode: 0o600 });
  const nowSec = Math.floor(Date.now() / 1000);
  await fs.writeFile(cachePath, JSON.stringify({
    status: 'fresh',
    generated_at: nowSec,
    expires_at: nowSec + 3600,
    sources: ['seed'],
    private: ['api', 'myorg/api'],
    patterns: [],
  }), { mode: 0o600 });

  const runner = createAntileakEngineRunner({ stateDir, cachePath, policyPath });
  assert.equal((await runner.inspectText('Use capital letters safely')).decision, 'allow');
  assert.equal((await runner.inspectText('call myapi helper')).decision, 'allow');
  assert.equal((await runner.inspectText('see api docs')).decision, 'block');
  assert.equal((await runner.inspectText('这是api仓库')).decision, 'block');
});
