// SPDX-License-Identifier: AGPL-3.0-only
// This file is part of LoomWard (织盾) and is licensed under GNU AGPLv3 with Additional Terms (see LICENSE and LICENSE-ADDITIONAL_TERMS-zh-CN.md; ref: LICENSE-ADDITIONAL_TERMS-en.md).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {
  buildSanitizedPythonEnv,
  classifySanitizedDryRunFindings,
  normalizeAntileakPolicy,
  normalizeCnbApiUrl,
  readAntileakCacheHealthSync,
  readAntileakConfigSync,
  resolveAntileakEnginePaths,
  runAntileakDoctor,
  runAntileakDryRun,
  runAntileakRefresh,
  spawnPythonScript,
  validateAntileakPolicyRegexes,
  validatePythonRegexList,
  writeAntileakConfigSync,
} from '../local/antileak-config.mjs';
import {
  fetchTrustedJson,
  normalizeCnbApiOrigin,
  refreshPrivateCacheNode,
  resolvePrivateReposNode,
  validatePublicHostIps,
} from '../local/antileak-network.mjs';
import { computePathChainStatSig, createBoundedPathAclCache } from '../local/host-safety.mjs';

async function makeTempState(t) {
  const base = await fs.mkdtemp(path.join(os.homedir(), '.lw-antileak-test-'));
  await fs.chmod(base, 0o700);
  const stateDir = path.join(base, 'state');
  const workspace = path.join(base, 'workspace');
  await fs.mkdir(stateDir, { mode: 0o700 });
  await fs.mkdir(workspace, { mode: 0o700 });
  t.after(async () => {
    await fs.rm(base, { recursive: true, force: true });
  });
  return { base, stateDir, workspace };
}

test('normalizeCnbApiUrl enforces trusted allowlist and rejects arbitrary hosts, IPs, credentials, and paths', () => {
  assert.equal(normalizeCnbApiUrl(''), 'https://api.cnb.cool');
  assert.equal(normalizeCnbApiUrl(undefined), 'https://api.cnb.cool');
  assert.equal(normalizeCnbApiUrl('https://api.cnb.cool'), 'https://api.cnb.cool');
  assert.equal(normalizeCnbApiUrl('https://api.cnb.cool/'), 'https://api.cnb.cool');

  for (const bad of [
    'http://api.cnb.cool',
    'https://attacker.tld',
    'https://api.cnb.cool.evil.tld',
    'https://127.0.0.1:8443',
    'https://169.254.169.254',
    'https://[::1]',
    'https://user:pass@api.cnb.cool',
    'https://api.cnb.cool/custom/path',
    'https://api.cnb.cool?token=1',
    'https://api.cnb.cool#frag',
    'https://api.cnb.cool.',
    'not-a-url',
  ]) {
    assert.throws(() => normalizeCnbApiUrl(bad), /cnbApi/i, `Expected rejection for ${bad}`);
  }
});

test('normalizeAntileakPolicy and validatePythonRegexList enforce camelCase + snake_case regex syntax, length, and ReDoS guardrails', async () => {
  // Default policy patterns must pass both synchronous normalization and Python validation.
  const { diskJson } = normalizeAntileakPolicy({}, {}, '');
  await validatePythonRegexList([...diskJson.forbidden_patterns, ...diskJson.secret_regexes]);
  await validateAntileakPolicyRegexes({}, {}, '');

  // Reject invalid / dangerous regexes submitted via EITHER camelCase OR snake_case.
  const badRegexes = [
    '[unclosed',
    '(unclosed',
    '*dangling',
    'a**',
    '(?m)inline_global',
    '(\\w+)\\1',
    '(?P<k>a)(?P=k)',
    'a{200}',
    'a'.repeat(257),
    '.*',
    '^$',
    '(a+)+$',
    '([a-z]+)*!',
    '(?:a+)+b',
  ];
  for (const pat of badRegexes) {
    assert.throws(() => normalizeAntileakPolicy({ forbiddenPatterns: [pat] }, {}, ''), Error, `camelCase forbiddenPatterns must reject ${pat}`);
    assert.throws(() => normalizeAntileakPolicy({ forbidden_patterns: [pat] }, {}, ''), Error, `snake_case forbidden_patterns must reject ${pat}`);
    assert.throws(() => normalizeAntileakPolicy({ secretRegexes: [pat] }, {}, ''), Error, `camelCase secretRegexes must reject ${pat}`);
    assert.throws(() => normalizeAntileakPolicy({ secret_regexes: [pat] }, {}, ''), Error, `snake_case secret_regexes must reject ${pat}`);
  }

  // Duplicate named capture groups rejected synchronously and in Python.
  assert.throws(
    () => normalizeAntileakPolicy({ forbidden_patterns: ['(?P<dup>foo)', '(?P<dup>bar)'] }, {}, ''),
    /duplicate named capture group/i,
  );
  await assert.rejects(
    () => validatePythonRegexList(['(?P<dup>foo)', '(?P<dup>bar)']),
    /duplicate|Invalid regex/i,
  );

  // Python validator catches subtle empty-string matching regexes and dynamic ReDoS patterns.
  await assert.rejects(
    () => validatePythonRegexList(['a*']),
    /empty string/i,
  );
  await assert.rejects(
    () => validatePythonRegexList(['(a|aa)+b']),
    /ReDoS|backtracking|timed out|nested/i,
  );
});

test('empty/invalid stateDir never points private_cache to engineDir and always includes sources: []', async () => {
  const paths = resolveAntileakEnginePaths();
  for (const badState of ['', '   ', null, undefined]) {
    const { diskJson } = normalizeAntileakPolicy({}, {}, badState);
    assert.equal(diskJson.private_cache, '');
    assert.notEqual(diskJson.private_cache, paths.engineDir);

    const health = readAntileakCacheHealthSync(badState);
    assert.equal(health.status, 'missing');
    assert.deepEqual(health.sources, []);

    const cfg = readAntileakConfigSync(badState);
    assert.equal(cfg.exists, false);
    assert.equal(cfg.cache.status, 'missing');
    assert.deepEqual(cfg.cache.sources, []);
  }

  assert.throws(() => writeAntileakConfigSync('', {}), /stateDir is required/i);
  await assert.rejects(() => runAntileakRefresh(''), /stateDir is required/i);
});

test('readAntileakCacheHealthSync strictly aligns with check.py/runner.mjs without synthesizing expiration', async t => {
  const { stateDir, workspace } = await makeTempState(t);
  const antileakDir = path.join(stateDir, 'antileak');
  await fs.mkdir(antileakDir, { recursive: true, mode: 0o700 });
  const cachePath = path.join(antileakDir, 'private-repos.json');
  const nowSec = Math.floor(Date.now() / 1000);

  // 1. status === 'error' returns 'error' even if expires_at is in the future.
  await fs.writeFile(cachePath, JSON.stringify({
    status: 'error',
    generated_at: nowSec,
    expires_at: nowSec + 3600,
    sources: ['cnb'],
    private: ['acme/secret'],
  }), { mode: 0o600 });
  const errHealth = readAntileakCacheHealthSync(stateDir, { workspaceRoots: [workspace] });
  assert.equal(errHealth.status, 'error');
  assert.equal(errHealth.privateCount, 0);

  // 2. Missing expires_at with generated_at returns 'stale' (never synthesizes expires_at from TTL!).
  await fs.writeFile(cachePath, JSON.stringify({
    generated_at: nowSec,
    sources: ['seed'],
    private: ['acme/secret'],
    patterns: [],
    owners: ['acme'],
  }), { mode: 0o600 });
  const noExpHealth = readAntileakCacheHealthSync(stateDir, { workspaceRoots: [workspace] });
  assert.equal(noExpHealth.status, 'stale');
  assert.equal(noExpHealth.expiresInSeconds, 0);

  // 3. Missing both expires_at and generated_at returns 'error'.
  await fs.writeFile(cachePath, JSON.stringify({ sources: [], private: [] }), { mode: 0o600 });
  const noTimeHealth = readAntileakCacheHealthSync(stateDir, { workspaceRoots: [workspace] });
  assert.equal(noTimeHealth.status, 'error');

  // 4. Expired expires_at returns 'stale'.
  await fs.writeFile(cachePath, JSON.stringify({
    generated_at: nowSec - 7200,
    expires_at: nowSec - 10,
    sources: ['cnb'],
    private: ['acme/secret'],
  }), { mode: 0o600 });
  const expiredHealth = readAntileakCacheHealthSync(stateDir, { workspaceRoots: [workspace] });
  assert.equal(expiredHealth.status, 'stale');

  // 5. Valid future expires_at returns 'fresh'.
  await fs.writeFile(cachePath, JSON.stringify({
    generated_at: nowSec,
    expires_at: nowSec + 1800,
    sources: ['cnb'],
    private: ['acme/secret-1', 'acme/secret-2'],
    patterns: ['INTERNAL_PAT'],
    owners: ['acme'],
  }), { mode: 0o600 });
  const freshHealth = readAntileakCacheHealthSync(stateDir, { workspaceRoots: [workspace] });
  assert.equal(freshHealth.status, 'fresh');
  assert.equal(freshHealth.privateCount, 2);
  assert.equal(freshHealth.patternCount, 1);
  assert.equal(freshHealth.ownerCount, 1);
  assert.deepEqual(freshHealth.sources, ['cnb']);

  // 6. Corrupt JSON returns 'corrupt'.
  await fs.writeFile(cachePath, '{not-json', { mode: 0o600 });
  const corruptHealth = readAntileakCacheHealthSync(stateDir, { workspaceRoots: [workspace] });
  assert.equal(corruptHealth.status, 'corrupt');
});

test('hasCnbTokenFile returns true only for real regular non-symlink files on disk', async t => {
  const { base } = await makeTempState(t);
  const missing = path.join(base, 'does-not-exist-token');
  const realFile = path.join(base, 'cnb-token');
  const linkFile = path.join(base, 'cnb-token-link');
  await fs.writeFile(realFile, 'Token: synthetic\n', { mode: 0o600 });
  await fs.symlink(realFile, linkFile);

  assert.equal(normalizeAntileakPolicy({}, { cnb_token_file: missing }, '').uiView.hasCnbTokenFile, false);
  assert.equal(normalizeAntileakPolicy({}, { cnb_token_file: linkFile }, '').uiView.hasCnbTokenFile, false);
  assert.equal(normalizeAntileakPolicy({}, { cnb_token_file: realFile }, '').uiView.hasCnbTokenFile, true);
});

test('runAntileakDryRun and runAntileakDoctor sanitize rule codes, private repos, R4 patterns, secrets, and host paths', async t => {
  const { stateDir, workspace } = await makeTempState(t);
  const antileakDir = path.join(stateDir, 'antileak');
  await fs.mkdir(antileakDir, { recursive: true, mode: 0o700 });
  const nowSec = Math.floor(Date.now() / 1000);
  const canaryRepo = 'acme/ultra-secret-repo-xyz';
  const canaryR4 = 'BIZ_CANARY_9911';

  await fs.writeFile(path.join(antileakDir, 'private-repos.json'), JSON.stringify({
    generated_at: nowSec,
    expires_at: nowSec + 3600,
    status: 'fresh',
    sources: ['seed'],
    owners: ['acme'],
    private: [canaryRepo],
    patterns: [canaryR4],
  }), { mode: 0o600 });

  writeAntileakConfigSync(stateDir, {
    forbiddenPatterns: ['DeepSeek[ _-]?R1', 'CANARY_R2_TERM'],
    secretRegexes: ['sk-canary-[A-Za-z0-9]{12,}'],
    expectedOwners: ['acme'],
  }, { workspaceRoots: [workspace] });

  // R1 private repo violation -> rule code ANTILEAK-R1, repo name NEVER echoed.
  const r1 = await runAntileakDryRun(stateDir, { text: `Check ${canaryRepo} now`, workspaceRoots: [workspace] });
  assert.equal(r1.decision, 'violation');
  assert.ok(r1.findings.some(f => f.startsWith('ANTILEAK-R1:')));
  assert.equal(JSON.stringify(r1).includes(canaryRepo), false);

  // R4 business pattern violation -> rule code ANTILEAK-R4, pattern NEVER echoed.
  const r4 = await runAntileakDryRun(stateDir, { text: `Value is ${canaryR4}`, workspaceRoots: [workspace] });
  assert.equal(r4.decision, 'violation');
  assert.ok(r4.findings.some(f => f.startsWith('ANTILEAK-R4:')));
  assert.equal(JSON.stringify(r4).includes(canaryR4), false);

  // R2 DeepSeek R1 violation -> classified as ANTILEAK-R2 (NOT misclassified as ANTILEAK-R1!).
  const r2 = await runAntileakDryRun(stateDir, { text: 'Using DeepSeek R1 locally', workspaceRoots: [workspace] });
  assert.equal(r2.decision, 'violation');
  assert.ok(r2.findings.some(f => f.startsWith('ANTILEAK-R2:')));
  assert.equal(r2.findings.some(f => f.startsWith('ANTILEAK-R1:')), false);

  // R7 secret violation -> ANTILEAK-R7, secret NEVER echoed.
  const r7 = await runAntileakDryRun(stateDir, { text: 'key=sk-canary-AbCdEf1234567890', workspaceRoots: [workspace] });
  assert.equal(r7.decision, 'violation');
  assert.ok(r7.findings.some(f => f.startsWith('ANTILEAK-R7:')));
  assert.equal(JSON.stringify(r7).includes('sk-canary-AbCdEf1234567890'), false);

  // Oversized dry-run rejected.
  await assert.rejects(
    () => runAntileakDryRun(stateDir, { text: 'x'.repeat(256 * 1024 + 1), workspaceRoots: [workspace] }),
    /256 KiB/,
  );

  // Doctor output scrubs host absolute paths, private repo names, and R4 patterns.
  const doc = await runAntileakDoctor(stateDir, { workspaceRoots: [workspace] });
  assert.ok(Array.isArray(doc.checks));
  const docJson = JSON.stringify(doc);
  assert.equal(docJson.includes(canaryRepo), false);
  assert.equal(docJson.includes(canaryR4), false);
  assert.equal(docJson.includes(os.homedir()), false);
  assert.equal(docJson.includes('/root/.claude'), false);
});

test('buildSanitizedPythonEnv and spawnPythonScript honor platform env, refresh auth, AbortSignal, and process-group kill', async () => {
  const fakeEnv = {
    PATH: '/usr/bin',
    SystemRoot: 'C:\\Windows',
    WINDIR: 'C:\\Windows',
    PATHEXT: '.COM;.EXE',
    TMPDIR: '/tmp',
    TEMP: '/tmp',
    TMP: '/tmp',
    CNB_TOKEN: 'cnb-secret-token',
    CNB_API: 'https://evil.tld',
    GUARD_SEED_B64: 'c2VlZA==',
    GUARD_SEED_JSON: '{"owners":[]}',
    HTTPS_PROXY: 'http://127.0.0.1:7890',
    NO_PROXY: 'localhost',
    UNRELATED_SECRET: 'must-not-leak',
  };

  const minimal = buildSanitizedPythonEnv('', { includeRefreshAuth: false, sourceEnv: fakeEnv });
  assert.equal(minimal.SystemRoot, 'C:\\Windows');
  assert.equal(minimal.WINDIR, 'C:\\Windows');
  assert.equal(minimal.PATHEXT, '.COM;.EXE');
  assert.equal(minimal.TMPDIR, '/tmp');
  assert.equal(minimal.CNB_TOKEN, undefined);
  assert.equal(minimal.GUARD_SEED_B64, undefined);
  assert.equal(minimal.HTTPS_PROXY, undefined);
  assert.equal(minimal.UNRELATED_SECRET, undefined);

  const refresh = buildSanitizedPythonEnv('', { includeRefreshAuth: true, sourceEnv: fakeEnv });
  assert.equal(refresh.CNB_TOKEN, 'cnb-secret-token');
  assert.equal(refresh.GUARD_SEED_B64, 'c2VlZA==');
  assert.equal(refresh.GUARD_SEED_JSON, '{"owners":[]}');
  assert.equal(refresh.HTTPS_PROXY, 'http://127.0.0.1:7890');
  assert.equal(refresh.NO_PROXY, 'localhost');
  assert.equal(refresh.CNB_API, undefined, 'Untrusted CNB_API must be dropped');
  assert.equal(refresh.UNRELATED_SECRET, undefined);

  // Pre-aborted AbortSignal short-circuits immediately.
  const preAborted = new AbortController();
  preAborted.abort();
  const preRes = await spawnPythonScript({ args: ['-c', 'print("hi")'], env: minimal, signal: preAborted.signal });
  assert.equal(preRes.ok, false);
  assert.equal(preRes.aborted, true);

  // In-flight AbortSignal terminates a sleeping python subprocess cleanly.
  const liveCtrl = new AbortController();
  setTimeout(() => liveCtrl.abort(), 80);
  const abortRes = await spawnPythonScript({
    args: ['-c', 'import time; time.sleep(30)'],
    env: minimal,
    timeoutMs: 5000,
    signal: liveCtrl.signal,
  });
  assert.equal(abortRes.ok, false);
  assert.equal(abortRes.aborted, true);
  assert.ok(abortRes.durationMs < 2000);

  // Timeout kills hung subprocess cleanly.
  const timeoutRes = await spawnPythonScript({
    args: ['-c', 'import time; time.sleep(30)'],
    env: minimal,
    timeoutMs: 120,
  });
  assert.equal(timeoutRes.ok, false);
  assert.equal(timeoutRes.timedOut, true);
});

test('requirePrivateState: false allows relaxed dirs/files while keeping O_NOFOLLOW/single-link/size/workspace guards, and POSIX fstat enforces 0600 when true', async t => {
  // 与其余严格状态夹具一致，祖先链必须可信；不能使用通常为 1777 的系统临时目录。
  const base = await fs.mkdtemp(path.join(os.homedir(), '.lw-al-relaxed-'));
  t.after(() => fs.rm(base, { recursive: true, force: true }));
  await fs.chmod(base, 0o755);
  const stateDir = path.join(base, 'state');
  const workspace = path.join(base, 'workspace');
  await fs.mkdir(stateDir, { mode: 0o755 });
  await fs.mkdir(workspace, { mode: 0o755 });

  // Write and read with requirePrivateState: false works on 0o755 state dir.
  const written = writeAntileakConfigSync(stateDir, { expectedOwners: ['demo'] }, {
    workspaceRoots: [workspace],
    requirePrivateState: false,
  });
  assert.equal(written.exists, true);
  const policyFile = path.join(stateDir, 'antileak', 'policy.json');
  await fs.chmod(policyFile, 0o644);
  const relaxedRead = readAntileakConfigSync(stateDir, {
    workspaceRoots: [workspace],
    requirePrivateState: false,
  });
  assert.equal(relaxedRead.error, null);
  assert.deepEqual(relaxedRead.config.expectedOwners, ['demo']);

  if (process.platform !== 'win32') {
    // 独立验证不可信祖先先拒绝，且仅改变此测试自己创建的目录。
    await fs.chmod(base, 0o777);
    try {
      assert.throws(
        () => readAntileakConfigSync(stateDir, { workspaceRoots: [workspace], requirePrivateState: true }),
        /parent directory is writable by an untrusted principal/,
      );
    } finally {
      await fs.chmod(base, 0o755);
    }
    // 文件读取错误按现有 UI 契约返回；宽权限内容不能进入有效配置。
    const strictRead = readAntileakConfigSync(stateDir, { workspaceRoots: [workspace], requirePrivateState: true });
    assert.equal(strictRead.exists, false);
    assert.match(strictRead.error, /permissions.*0600/);
    assert.equal(strictRead.config.expectedOwners.includes('demo'), false);
    // 目录权限属于前置安全检查，仍然直接拒绝。
    await fs.chmod(path.join(stateDir, 'antileak'), 0o755);
    assert.throws(() => readAntileakConfigSync(stateDir, { workspaceRoots: [workspace], requirePrivateState: true }), /0700/);

    // Even with requirePrivateState: false, symlinks and hardlinks are still rejected!
    const linkAlias = path.join(stateDir, 'antileak', 'hardlink-alias.json');
    await fs.link(policyFile, linkAlias);
    const hardlinkRead = readAntileakConfigSync(stateDir, {
      workspaceRoots: [workspace],
      requirePrivateState: false,
    });
    assert.ok(hardlinkRead.error, 'Hard-linked policy file must be rejected even when requirePrivateState=false');
    await fs.unlink(linkAlias);

    const target = path.join(base, 'outside-policy.json');
    await fs.writeFile(target, '{}', { mode: 0o600 });
    await fs.unlink(policyFile);
    await fs.symlink(target, policyFile);
    assert.throws(
      () => readAntileakConfigSync(stateDir, { workspaceRoots: [workspace], requirePrivateState: false }),
      /symbolic link/i,
    );
  }

  // Storing anti-leak config inside workspace is always rejected.
  assert.throws(
    () => writeAntileakConfigSync(workspace, { expectedOwners: ['demo'] }, { workspaceRoots: [workspace], requirePrivateState: false }),
    /outside the mounted workspace/i,
  );
});

test('createBoundedPathAclCache enforces 5s TTL, stat invalidation, and max 128-entry LRU cap', () => {
  const cache = createBoundedPathAclCache({ ttlMs: 5000, maxEntries: 128 });
  cache.set('f:c:\\state\\a.json', 'sig-1', 1000);
  assert.equal(cache.get('f:c:\\state\\a.json', 'sig-1', 5999), true);
  // Stat change invalidates immediately.
  assert.equal(cache.get('f:c:\\state\\a.json', 'sig-2', 2000), false);
  assert.equal(cache.size(), 0);

  // TTL expiry invalidates.
  cache.set('f:c:\\state\\b.json', 'sig-b', 1000);
  assert.equal(cache.get('f:c:\\state\\b.json', 'sig-b', 6000), false);

  // Max 128 entries evicts oldest entry.
  for (let i = 0; i < 135; i++) {
    cache.set(`f:item-${i}`, `sig-${i}`, 1000);
  }
  assert.equal(cache.size(), 128);
  assert.equal(cache.get('f:item-0', 'sig-0', 2000), false);
  assert.equal(cache.get('f:item-134', 'sig-134', 2000), true);
});

test('Round 2 hardening: catches bounded-repeat/alternation ReDoS, honors [R1]-[R7] dry-run prefixes, and detects ancestor stat/symlink changes', async t => {
  const redosPatterns = [
    '(z+){16}$',
    '(z+){2,16}$',
    '(a+){8}',
    '(z|z)+$',
    '(x|xx)+$',
    '([c-z]|[c-z])+$',
    '(z{1,4}){16}$',
  ];
  for (const pat of redosPatterns) {
    assert.throws(
      () => normalizeAntileakPolicy({ forbiddenPatterns: [pat] }, {}, ''),
      /ReDoS|backtracking|nested/i,
      `normalizeAntileakPolicy must reject ${pat}`,
    );
    await assert.rejects(
      () => validatePythonRegexList([pat]),
      /ReDoS|backtracking|timed out|nested/i,
      `validatePythonRegexList must reject ${pat}`,
    );
  }

  // Cross-list duplicate named capture group rejected synchronously and in validateAntileakPolicyRegexes.
  assert.throws(
    () => normalizeAntileakPolicy({ secretRegexes: ['(?P<dup>bar)'] }, { forbidden_patterns: ['(?P<dup>foo)'] }, ''),
    /duplicate named capture group/i,
  );
  await assert.rejects(
    () => validateAntileakPolicyRegexes({ secretRegexes: ['(?P<dup>bar)'] }, { forbidden_patterns: ['(?P<dup>foo)'] }, ''),
    /duplicate named capture group/i,
  );

  // [R1]-[R7] explicit bracket prefixes take precedence over legacy keyword fallback.
  const classified = classifySanitizedDryRunFindings(
    '[R2] SECRET:foo\n[R7] SECRET:ghp_1234…(凭据已脱敏,40字符)\n[R1] 私有仓名: canary',
    'violation',
  );
  assert.equal(classified[0].startsWith('ANTILEAK-R2:'), true);
  assert.equal(classified[1].startsWith('ANTILEAK-R7:'), true);
  assert.equal(classified[2].startsWith('ANTILEAK-R1:'), true);

  // computePathChainStatSig reflects ancestor metadata changes and rejects symlinked ancestors.
  const { stateDir } = await makeTempState(t);
  const nestedDir = path.join(stateDir, 'nested');
  await fs.mkdir(nestedDir, { mode: 0o700 });
  const targetFile = path.join(nestedDir, 'policy.json');
  await fs.writeFile(targetFile, '{}', { mode: 0o600 });
  const sigBefore = computePathChainStatSig(targetFile, false);
  await fs.chmod(nestedDir, 0o750);
  const sigAfter = computePathChainStatSig(targetFile, false);
  assert.notEqual(sigBefore, sigAfter);
  await fs.chmod(nestedDir, 0o700);
  if (process.platform !== 'win32') {
    const linkParent = path.join(stateDir, 'linked-nested');
    await fs.symlink(nestedDir, linkParent);
    assert.throws(() => computePathChainStatSig(path.join(linkParent, 'policy.json'), false), /symbolic link/i);
  }
});

test('Node antileak refreshPrivateCacheNode and resolvePrivateReposNode enforce TLS/SSRF policy, pagination limits, and secret redaction', async t => {
  const { stateDir, workspace } = await makeTempState(t);
  const antileakDir = path.join(stateDir, 'antileak');
  await fs.mkdir(antileakDir, { recursive: true, mode: 0o700 });
  const cachePath = path.join(antileakDir, 'private-repos.json');
  const seedPath = path.join(antileakDir, 'seed.json');
  const tokenFile = path.join(antileakDir, 'cnb.token');
  const negCachePath = path.join(antileakDir, 'neg-cache.json');
  await fs.writeFile(seedPath, JSON.stringify({
    owners: ['SeedOwner'],
    private: ['SeedOwner/seed-secret'],
    patterns: ['(?P<tok>seed_[0-9]+)'],
  }), { mode: 0o600 });
  await fs.writeFile(tokenFile, 'Token: cnb-secret-token-xyz\n', { mode: 0o600 });

  writeAntileakConfigSync(stateDir, {
    expectedOwners: ['CaseOrg', 'CnbTop'],
    cnbTokenFile: tokenFile,
  }, { workspaceRoots: [workspace], requirePrivateState: false });
  const policyPath = path.join(antileakDir, 'policy.json');

  // 1. Validate allowlist / SSRF / proxy scheme guards in fetchTrustedJson.
  assert.equal(normalizeCnbApiOrigin(''), 'https://api.cnb.cool');
  assert.throws(() => normalizeCnbApiOrigin('https://evil.example.com'), /allowlist/i);
  for (const badIp of ['127.0.0.1', '100.64.0.1', '2001::1', '2001:2::1']) {
    await assert.rejects(() => validatePublicHostIps('api.github.com', async () => [{ address: badIp, family: badIp.includes(':') ? 6 : 4 }]), /non-public/i);
  }
  await assert.rejects(() => fetchTrustedJson('https://evil.example.com/user'), /allowlist/i);
  await assert.rejects(() => fetchTrustedJson('https://api.github.com/user', { env: { HTTPS_PROXY: 'socks5://127.0.0.1:1080' } }), /proxy/i);
  await assert.rejects(() => fetchTrustedJson('https://api.github.com/user', { env: {}, lookupFn: async () => [{ address: '127.0.0.1', family: 4 }] }), /non-public/i);

  // 2. Full refresh merging seed + GitHub token + CNB group/subgroup + case-folded expected_owners.
  const ghSecret = 'ghp_node_secret_token_999';
  const mockRequest = async url => {
    if (url === 'https://api.github.com/user') return { statusCode: 200, headers: {}, data: { login: 'GhUser' } };
    if (url.startsWith('https://api.github.com/user/repos')) {
      return { statusCode: 200, headers: {}, data: [{ full_name: 'CaseOrg/gh-hidden-repo', private: true, fork: false }] };
    }
    if (url.includes('/orgs/')) return { statusCode: 200, headers: {}, data: [] };
    if (url.startsWith('https://api.cnb.cool/user/groups?')) {
      return { statusCode: 200, headers: {}, data: [{ path: 'CnbTop' }] };
    }
    if (url.startsWith('https://api.cnb.cool/user/groups/CnbTop?')) {
      return { statusCode: 200, headers: {}, data: [{ path: 'CnbTop/cnb-empty-sub' }] };
    }
    if (url.startsWith('https://api.cnb.cool/user/groups/CnbTop/cnb-empty-sub?')) {
      return { statusCode: 200, headers: {}, data: [] };
    }
    if (url.startsWith('https://api.cnb.cool/CnbTop/-/repos?')) {
      return { statusCode: 200, headers: {}, data: [{ name: 'cnb-secret', path: 'CnbTop/cnb-secret', visibility_level: 'private' }] };
    }
    if (url.startsWith('https://api.cnb.cool/CnbTop/cnb-empty-sub/-/repos?')) {
      return { statusCode: 200, headers: {}, data: [] };
    }
    throw new Error(`Unexpected URL: ${url}`);
  };

  const refreshed = await runAntileakRefresh(stateDir, {
    workspaceRoots: [workspace],
    requirePrivateState: false,
    retryDelayMs: 0,
    requestJson: mockRequest,
    runGh: async () => null,
    pythonPath: null,
  });
  // Configure seed/token in process.env briefly for runAntileakRefresh path, or verify directly with refreshPrivateCacheNode.
  assert.equal(refreshed.ok, false); // Without seed/GH_TOKEN env, expected CaseOrg was missing -> fail-closed!

  const direct = await refreshPrivateCacheNode({
    policyPath,
    cachePath,
    seedPath,
    env: { GH_TOKEN_1: ghSecret, CNB_TOKEN: 'cnb-secret-token-xyz' },
    retryDelayMs: 0,
    requestJson: mockRequest,
    runGh: async () => null,
  });
  assert.equal(direct.ok, true);
  assert.deepEqual(direct.sources, ['seed', 'token1', 'cnb']);
  const written = JSON.parse(await fs.readFile(cachePath, 'utf8'));
  assert.equal(written.status, 'fresh');
  assert.ok(written.private.includes('CaseOrg/gh-hidden-repo'));
  assert.ok(written.private.includes('CnbTop/cnb-secret'));
  assert.ok(written.owners.includes('cnb-empty-sub'));
  assert.equal(readAntileakCacheHealthSync(stateDir, { workspaceRoots: [workspace], requirePrivateState: false }).status, 'fresh');

  // 3. Fail-closed on 10-page truncation without overwriting existing cache.
  const prevCacheText = await fs.readFile(cachePath, 'utf8');
  await assert.rejects(
    () => refreshPrivateCacheNode({
      policyPath,
      cachePath,
      env: { GH_TOKEN_1: ghSecret },
      retryDelayMs: 0,
      runGh: async () => null,
      requestJson: async url => {
        if (url === 'https://api.github.com/user') return { statusCode: 200, headers: {}, data: { login: 'u' } };
        return {
          statusCode: 200,
          headers: {},
          data: Array.from({ length: 100 }, (_, i) => ({ full_name: `o/r${i}`, private: true, fork: false })),
        };
      },
    }),
    /1000-item limit/,
  );
  assert.equal(await fs.readFile(cachePath, 'utf8'), prevCacheText);

  // 4. Symlink seed file rejected.
  if (process.platform !== 'win32') {
    const linkSeed = path.join(antileakDir, 'link-seed.json');
    await fs.symlink(seedPath, linkSeed);
    await assert.rejects(
      () => refreshPrivateCacheNode({ policyPath, cachePath, seedPath: linkSeed, env: {}, retryDelayMs: 0, runGh: async () => null }),
      /Symbolic link rejected/i,
    );
  }

  // 5. resolvePrivateReposNode handles private > error > public > absent, 403 rate-limit, CNB subgroup skip, and neg-cache.
  let apiCalls = 0;
  const resolved = await resolvePrivateReposNode(['cnb-secret', 'rate-limited', 'subgroup-only'], {
    policyPath,
    cachePath,
    negCachePath,
    env: { GH_TOKEN_1: ghSecret, CNB_TOKEN: 'cnb-secret-token-xyz' },
    retryDelayMs: 0,
    runGh: async () => null,
    requestJson: async url => {
      apiCalls += 1;
      if (url.startsWith('https://api.cnb.cool/') && url.endsWith('/cnb-secret')) {
        return { statusCode: 200, headers: {}, data: { visibility_level: 'private' } };
      }
      if (url.endsWith('/rate-limited')) {
        return { statusCode: 403, headers: { 'x-ratelimit-remaining': '0' }, data: null };
      }
      if (url.startsWith('https://api.cnb.cool/') && url.endsWith('/subgroup-only')) {
        return { statusCode: 200, headers: {}, data: { path: 'CnbTop/subgroup-only' } };
      }
      return { statusCode: 404, headers: {}, data: null };
    },
  });
  assert.equal(resolved['cnb-secret'].status, 'private');
  assert.equal(resolved['cnb-secret'].owner, 'CnbTop');
  assert.equal(resolved['rate-limited'].status, 'error');
  assert.equal(resolved['subgroup-only'].status, 'absent');

  const beforeCalls = apiCalls;
  const cachedHit = await resolvePrivateReposNode(['subgroup-only'], {
    policyPath,
    cachePath,
    negCachePath,
    env: { GH_TOKEN_1: ghSecret, CNB_TOKEN: 'cnb-secret-token-xyz' },
    retryDelayMs: 0,
    runGh: async () => null,
    requestJson: async () => { throw new Error('Should hit negative cache'); },
  });
  assert.equal(cachedHit['subgroup-only'].cached, true);
  assert.equal(apiCalls, beforeCalls);

  // 6. runAntileakRefresh runs cleanly via Node and scrubs sensitive repo/token details from message.
  const prevCnbTok = process.env.CNB_TOKEN;
  const prevGhTok = process.env.GH_TOKEN_1;
  process.env.CNB_TOKEN = 'cnb-secret-token-xyz';
  process.env.GH_TOKEN_1 = ghSecret;
  try {
    const uiRefresh = await runAntileakRefresh(stateDir, {
      workspaceRoots: [workspace],
      requirePrivateState: false,
      retryDelayMs: 0,
      requestJson: mockRequest,
      runGh: async () => null,
    });
    assert.equal(uiRefresh.ok, true);
    assert.equal(uiRefresh.cache.status, 'fresh');
    assert.equal(uiRefresh.message.includes(ghSecret), false);
    assert.equal(uiRefresh.message.includes('gh-hidden-repo'), false);
  } finally {
    if (prevCnbTok === undefined) delete process.env.CNB_TOKEN; else process.env.CNB_TOKEN = prevCnbTok;
    if (prevGhTok === undefined) delete process.env.GH_TOKEN_1; else process.env.GH_TOKEN_1 = prevGhTok;
  }

  // 7. Regression tests: ignore HTTP_PROXY for HTTPS, NO_PROXY enforces pinned DNS check, token-first resolution + gh 404 => absent,
  // and symlinked stateDir is rejected BEFORE mkdirSync creates subdirectories inside link target.
  await assert.rejects(
    () => fetchTrustedJson('https://api.github.com/user', {
      env: { HTTP_PROXY: 'http://127.0.0.1:9999' },
      lookupFn: async () => [{ address: '127.0.0.1', family: 4 }],
    }),
    /non-public/i,
  );
  await assert.rejects(
    () => fetchTrustedJson('https://api.github.com/user', {
      env: { HTTPS_PROXY: 'http://127.0.0.1:9999', NO_PROXY: 'api.github.com' },
      lookupFn: async () => [{ address: '127.0.0.1', family: 4 }],
    }),
    /non-public/i,
  );

  const ghDualCachePath = path.join(antileakDir, 'dual-sources.json');
  await fs.writeFile(ghDualCachePath, JSON.stringify({
    private: [],
    owners: ['CaseOrg'],
    covered_owners: ['CaseOrg'],
    patterns: [],
    sources: ['gh', 'token1'],
    ttl: 28800,
    status: 'fresh',
  }));
  let ghCalledForTokenHit = false;
  const dualRes = await resolvePrivateReposNode(['token-owned', 'gh-missing'], {
    policyPath,
    cachePath: ghDualCachePath,
    negCachePath: '',
    env: { GH_TOKEN_1: ghSecret },
    retryDelayMs: 0,
    requestJson: async url => {
      if (url.endsWith('/CaseOrg/token-owned')) return { statusCode: 200, headers: {}, data: { private: true } };
      return { statusCode: 404, headers: {}, data: null };
    },
    runGh: async args => {
      if (args[0].includes('token-owned')) {
        ghCalledForTokenHit = true;
        return null;
      }
      const err = new Error('gh: Not Found (HTTP 404)');
      err.stderr = 'gh: Not Found (HTTP 404)';
      throw err;
    },
  });
  assert.equal(ghCalledForTokenHit, false, 'GH_TOKEN_1 should resolve private repo without falling back to gh CLI');
  assert.equal(dualRes['token-owned'].status, 'private');
  assert.equal(dualRes['gh-missing'].status, 'absent', 'gh HTTP 404 should map to absent rather than error');

  if (process.platform !== 'win32') {
    const parentRoot = path.dirname(stateDir);
    const victimDir = await fs.mkdtemp(path.join(parentRoot, 'victim-'));
    const linkState = path.join(parentRoot, 'symlink-state');
    await fs.symlink(victimDir, linkState);
    await assert.rejects(
      () => runAntileakRefresh(linkState, { workspaceRoots: [workspace], requirePrivateState: false, pythonPath: null }),
      /non-linked directory|symbolic links?/i,
    );
    assert.equal(
      await fs.stat(path.join(victimDir, 'antileak')).then(() => true, () => false),
      false,
      'Symlink target must never receive antileak subdir',
    );
  }
});
