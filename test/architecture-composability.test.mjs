// SPDX-License-Identifier: AGPL-3.0-only
// This file is part of LoomWard (织盾) and is licensed under GNU AGPLv3 with Additional Terms (see LICENSE and LICENSE-ADDITIONAL_TERMS-zh-CN.md; ref: LICENSE-ADDITIONAL_TERMS-en.md).
// End-to-end verification of PQ-signed minimal profile bundles, isolated live daemon execution, and one-click installers.
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { pathToFileURL } from 'node:url';
import zlib from 'node:zlib';
import { sha256FileSync } from '../local/host-safety.mjs';
import { signCanonicalPq, verifyInstalledReleaseSync } from '../local/release-integrity.mjs';
import {
  buildReleaseBundle,
  generatePqSigningKeyPair,
  verifyReleaseBundle,
} from '../scripts/build-release-bundle.mjs';
import { installHardened, manageSystemdUserServices, setupHost } from '../scripts/host-cli.mjs';

const REPO_ROOT = path.resolve(import.meta.dirname, '..');

async function makeIsolatedTempRoot(t, prefix = '.lw-comp-') {
  const base = await fsp.mkdtemp(path.join(os.homedir(), prefix));
  if (process.platform !== 'win32') await fsp.chmod(base, 0o700);
  t.after(async () => {
    assert.equal(path.dirname(base), os.homedir());
    assert.ok(path.basename(base).startsWith(prefix));
    await fsp.rm(base, { recursive: true, force: true });
  });
  return base;
}

function assertNoSymlinksTree(rootDir) {
  const walk = dir => {
    const st = fs.lstatSync(dir);
    assert.equal(st.isSymbolicLink(), false, `Unexpected symlink dir: ${dir}`);
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      assert.equal(entry.isSymbolicLink(), false, `Unexpected symlink entry: ${path.join(dir, entry.name)}`);
      if (entry.isDirectory()) {
        walk(path.join(dir, entry.name));
      }
    }
  };
  walk(rootDir);
}

function createFakeSandboxRuntime() {
  return {
    async handleRpc(body) {
      if (body.method === 'initialize') {
        return {
          jsonrpc: '2.0',
          id: body.id ?? null,
          result: { protocolVersion: '2025-11-25', serverInfo: { name: 'fake-sandbox', version: '1.0.0' } },
        };
      }
      if (body.method === 'tools/list') {
        return {
          jsonrpc: '2.0',
          id: body.id ?? null,
          result: {
            tools: [
              {
                name: 'read_file',
                description: 'Read file',
                inputSchema: { type: 'object', properties: { path: { type: 'string' } }, required: ['path'] },
              },
            ],
          },
        };
      }
      if (body.method === 'tools/call') {
        return {
          jsonrpc: '2.0',
          id: body.id ?? null,
          result: { content: [{ type: 'text', text: JSON.stringify({ path: body.params?.arguments?.path || '' }) }] },
        };
      }
      return { jsonrpc: '2.0', id: body.id ?? null, result: {} };
    },
    async close() {},
  };
}

function buildSyntheticTarGz({ entryName, typeflag = '0', linkname = '', content = '' }) {
  const header = Buffer.alloc(512, 0);
  header.write(entryName, 0, Math.min(100, Buffer.byteLength(entryName)), 'utf8');
  header.write(typeflag === '2' ? '0000777\0' : '0000644\0', 100, 8, 'ascii');
  header.write('0000000\0', 108, 8, 'ascii');
  header.write('0000000\0', 116, 8, 'ascii');
  const bodyBuf = typeflag === '0' ? Buffer.from(content, 'utf8') : Buffer.alloc(0);
  header.write(bodyBuf.length.toString(8).padStart(11, '0') + '\0', 124, 12, 'ascii');
  header.write('00000000000\0', 136, 12, 'ascii');
  header.fill(0x20, 148, 156);
  header.write(typeflag, 156, 1, 'ascii');
  if (linkname) {
    header.write(linkname, 157, Math.min(100, Buffer.byteLength(linkname)), 'utf8');
  }
  header.write('ustar\0', 257, 6, 'ascii');
  header.write('00', 263, 2, 'ascii');
  let sum = 0;
  for (let i = 0; i < 512; i++) sum += header[i];
  header.write(sum.toString(8).padStart(6, '0') + '\0 ', 148, 8, 'ascii');

  const padLen = bodyBuf.length % 512 === 0 ? 0 : 512 - (bodyBuf.length % 512);
  const full = Buffer.concat([header, bodyBuf, Buffer.alloc(padLen, 0), Buffer.alloc(1024, 0)]);
  return zlib.gzipSync(full);
}

test('Phase 5: minimal profile bundles physically omit excluded packages, avoid symlinks, verify PQ signatures, and boot isolated live daemons', async t => {
  const tmpBase = await makeIsolatedTempRoot(t);
  const mlDsaKeys = generatePqSigningKeyPair({ algorithm: 'ml-dsa-65' });
  const slhDsaKeys = generatePqSigningKeyPair({ algorithm: 'slh-dsa-sha2-128f' });

  // 1. local-core bundle: includes shared/kernel/host only, with zero symlinks and working node_modules shims.
  const localCoreDir = path.join(tmpBase, 'bundle-local-core');
  const localCoreRes = await buildReleaseBundle({
    sourceRoot: REPO_ROOT,
    outDir: localCoreDir,
    profile: 'local-core',
    includeNodeModules: true,
    privateKeyPem: mlDsaKeys.privateKeyPem,
    algorithm: 'ml-dsa-65',
  });
  assertNoSymlinksTree(localCoreDir);
  assert.deepEqual(localCoreRes.rpm.rootPlugins.map(p => p.id), ['host']);
  assert.equal(fs.existsSync(path.join(localCoreDir, 'packages/sandbox')), false);
  assert.equal(fs.existsSync(path.join(localCoreDir, 'packages/cloud-relay')), false);
  assert.equal(fs.existsSync(path.join(localCoreDir, 'packages/console')), false);
  assert.equal(fs.existsSync(path.join(localCoreDir, 'plugins')), false);
  assert.equal(fs.existsSync(path.join(localCoreDir, 'cloud')), false);
  assert.equal(fs.existsSync(path.join(localCoreDir, 'container')), false);
  assert.equal(
    fs.existsSync(path.join(localCoreDir, 'node_modules/@cloudflare/workers-oauth-provider')),
    false,
    'local-core must omit cloudflare OAuth worker runtime dependency',
  );
  const localCoreVerified = verifyReleaseBundle({
    bundleDir: localCoreDir,
    publicKeyPem: mlDsaKeys.publicKeyPem,
    expectedProfile: 'local-core',
  });
  assert.equal(localCoreVerified.verifiedSignature, true);
  assert.equal(localCoreVerified.algorithm, 'ml-dsa-65');

  // Boot live daemon directly inside isolated local-core bundle directory outside REPO_ROOT.
  const lcState = path.join(tmpBase, 'lc-state');
  await fsp.mkdir(lcState, { mode: 0o700 });
  const { startLoomWardDaemon: startLocalCoreDaemon } = await import(
    pathToFileURL(path.join(localCoreDir, 'packages/host/src/daemon.mjs')).href
  );
  const lcDaemon = await startLocalCoreDaemon({
    rootDir: localCoreDir,
    profile: 'local-core',
    requireFrozenRpm: true,
    stateDir: lcState,
    workspaceRoots: [tmpBase],
    enableMcpHub: false,
    enableAntileak: false,
  });
  t.after(() => lcDaemon.stop());
  const lcSummary = lcDaemon.getKernelSummary();
  assert.deepEqual(lcSummary.roots.map(r => r.id), ['host']);
  const initRes = await lcDaemon.localIngress.dispatchRpc({
    jsonrpc: '2.0',
    id: 'lc-1',
    method: 'initialize',
    params: { protocolVersion: '2025-11-25' },
  });
  assert.ok(initRes.result?.protocolVersion);
  const pingRes = await lcDaemon.localIngress.dispatchRpc({ jsonrpc: '2.0', id: 'lc-2', method: 'ping' });
  assert.deepEqual(pingRes.result, {});
  const listRes = await lcDaemon.localIngress.dispatchRpc({ jsonrpc: '2.0', id: 'lc-3', method: 'tools/list' });
  assert.deepEqual(listRes.result.tools, []);
  const deniedToolRes = await lcDaemon.localIngress.dispatchRpc(
    { jsonrpc: '2.0', id: 'lc-4', method: 'tools/call', params: { name: 'read_file', arguments: { path: 'a.txt' } } },
    { requestId: 'req_lc_denied' },
  );
  assert.equal(
    deniedToolRes.error?.data?.code,
    'CAPABILITY_DISABLED',
    'Without sandbox provider, read_file must deny fail-closed instead of executing natively',
  );
  await lcDaemon.stop();

  // 2. desktop bundle: has host/sandbox/console + out-of-process antileak, omits cloud-relay and other plugins.
  const desktopDir = path.join(tmpBase, 'bundle-desktop');
  const desktopRes = await buildReleaseBundle({
    sourceRoot: REPO_ROOT,
    outDir: desktopDir,
    profile: 'desktop',
    includeNodeModules: true,
    privateKeyPem: mlDsaKeys.privateKeyPem,
    algorithm: 'ml-dsa-65',
  });
  assertNoSymlinksTree(desktopDir);
  assert.deepEqual(desktopRes.rpm.rootPlugins.map(p => p.id), ['console', 'host', 'sandbox']);
  assert.equal(fs.existsSync(path.join(desktopDir, 'packages/cloud-relay')), false);
  assert.equal(fs.existsSync(path.join(desktopDir, 'cloud')), false);
  assert.equal(fs.existsSync(path.join(desktopDir, 'plugins/decisions')), false);
  assert.equal(fs.existsSync(path.join(desktopDir, 'plugins/mcp-hub')), false);
  assert.equal(fs.existsSync(path.join(desktopDir, 'plugins/adapters')), false);
  assert.equal(fs.existsSync(path.join(desktopDir, 'plugins/antileak/src/index.mjs')), true);
  assert.equal(verifyReleaseBundle({ bundleDir: desktopDir, publicKeyPem: mlDsaKeys.publicKeyPem }).profile, 'desktop');

  const dtState = path.join(tmpBase, 'dt-state');
  const dtWs = path.join(tmpBase, 'dt-ws');
  await fsp.mkdir(dtState, { mode: 0o700 });
  await fsp.mkdir(dtWs, { mode: 0o700 });
  const { startLoomWardDaemon: startDesktopDaemon } = await import(
    pathToFileURL(path.join(desktopDir, 'packages/host/src/daemon.mjs')).href
  );
  const dtDaemon = await startDesktopDaemon({
    rootDir: desktopDir,
    profile: 'desktop',
    requireFrozenRpm: true,
    stateDir: dtState,
    workspaceRoots: [dtWs],
    sandboxRuntime: createFakeSandboxRuntime(),
    enableAntileak: true,
  });
  t.after(() => dtDaemon.stop());
  const antileakUnit = dtDaemon.control.units().find(u => u.id === 'antileak');
  assert.equal(antileakUnit?.mode, 'out-of-process');
  assert.ok(Number.isInteger(antileakUnit?.pid) && antileakUnit.pid !== process.pid);
  await dtDaemon.stop();
  assert.throws(() => process.kill(antileakUnit.pid, 0), { code: 'ESRCH' });

  // Disabling mandatory antileak in desktop profile must latch MANDATORY_INSPECTOR_UNAVAILABLE fail-closed.
  const dtFailState = path.join(tmpBase, 'dt-fail-state');
  await fsp.mkdir(dtFailState, { mode: 0o700 });
  const dtFailDaemon = await startDesktopDaemon({
    rootDir: desktopDir,
    profile: 'desktop',
    requireFrozenRpm: true,
    stateDir: dtFailState,
    workspaceRoots: [dtWs],
    sandboxRuntime: createFakeSandboxRuntime(),
    enableAntileak: false,
  });
  t.after(() => dtFailDaemon.stop());
  assert.equal(dtFailDaemon.getKernelSummary().unavailableMandatoryInspectors.includes('antileak'), true);
  const failClosedRes = await dtFailDaemon.localIngress.dispatchRpc(
    { jsonrpc: '2.0', id: 'dt-fc-1', method: 'tools/call', params: { name: 'read_file', arguments: { path: 'x.txt' } } },
    { requestId: 'req_dt_fc' },
  );
  assert.equal(failClosedRes.error?.data?.code, 'MANDATORY_INSPECTOR_UNAVAILABLE');
  await dtFailDaemon.stop();

  // 3. remote bundle: has host/sandbox/cloud-relay + cloudflare dep, omits console and all plugins.
  const remoteDir = path.join(tmpBase, 'bundle-remote');
  const remoteRes = await buildReleaseBundle({
    sourceRoot: REPO_ROOT,
    outDir: remoteDir,
    profile: 'remote',
    includeNodeModules: true,
    privateKeyPem: mlDsaKeys.privateKeyPem,
  });
  assertNoSymlinksTree(remoteDir);
  assert.deepEqual(remoteRes.rpm.rootPlugins.map(p => p.id), ['cloud-relay', 'host', 'sandbox']);
  assert.equal(fs.existsSync(path.join(remoteDir, 'packages/console')), false);
  assert.equal(fs.existsSync(path.join(remoteDir, 'plugins')), false);
  assert.equal(fs.existsSync(path.join(remoteDir, 'cloud/index.mjs')), true);
  assert.equal(fs.existsSync(path.join(remoteDir, 'node_modules/@cloudflare/workers-oauth-provider/package.json')), true);

  // 4. full bundle signed with SLH-DSA-SHA2-128f covers all 10 components and 4 root plugins.
  const fullDir = path.join(tmpBase, 'bundle-full');
  const fullRes = await buildReleaseBundle({
    sourceRoot: REPO_ROOT,
    outDir: fullDir,
    profile: 'full',
    includeNodeModules: false,
    privateKeyPem: slhDsaKeys.privateKeyPem,
    algorithm: 'slh-dsa-sha2-128f',
    keyId: 'slh-backup-1',
  });
  assert.deepEqual(fullRes.rpm.rootPlugins.map(p => p.id), ['cloud-relay', 'console', 'host', 'sandbox']);
  assert.equal(fullRes.manifest.components.length, 10);
  const verifiedFull = verifyReleaseBundle({
    bundleDir: fullDir,
    publicKeyPem: slhDsaKeys.publicKeyPem,
    expectedProfile: 'full',
  });
  assert.equal(verifiedFull.algorithm, 'slh-dsa-sha2-128f');
  assert.equal(verifiedFull.verifiedSignature, true);
});

test('Phase 5: verifyReleaseBundle rejects non-PQ keys, unsigned bundles by default, and any file/manifest/dep/symlink tampering; CLI works end-to-end', async t => {
  const tmpBase = await makeIsolatedTempRoot(t, '.lw-pq-');
  const cliPriv = path.join(tmpBase, 'release.priv.pem');
  const cliPub = path.join(tmpBase, 'release.pub.pem');

  // CLI keygen -> build -> verify
  execFileSync(
    process.execPath,
    [path.join(REPO_ROOT, 'scripts/build-release-bundle.mjs'), 'keygen', '--out-private', cliPriv, '--out-public', cliPub, '--algorithm', 'ml-dsa-65'],
    { cwd: REPO_ROOT, encoding: 'utf8' },
  );
  const bundleDir = path.join(tmpBase, 'signed-bundle');
  const archiveFile = path.join(tmpBase, 'signed-bundle.tar.gz');
  execFileSync(
    process.execPath,
    [
      path.join(REPO_ROOT, 'scripts/build-release-bundle.mjs'),
      'build',
      '--profile', 'local-core',
      '--out', bundleDir,
      '--archive', archiveFile,
      '--include-deps',
      '--sign-key', cliPriv,
      '--algorithm', 'ml-dsa-65',
    ],
    { cwd: REPO_ROOT, encoding: 'utf8' },
  );
  const verifyCliOut = execFileSync(
    process.execPath,
    [
      path.join(REPO_ROOT, 'scripts/build-release-bundle.mjs'),
      'verify',
      '--bundle', bundleDir,
      '--pubkey', cliPub,
      '--profile', 'local-core',
    ],
    { cwd: REPO_ROOT, encoding: 'utf8' },
  );
  assert.equal(JSON.parse(verifyCliOut).verifiedSignature, true);
  assert.equal(fs.existsSync(archiveFile), true);

  const validPubPem = fs.readFileSync(cliPub, 'utf8');
  const validPrivPem = fs.readFileSync(cliPriv, 'utf8');

  // Reject RSA, ECDSA, and Ed25519 keys cleanly.
  const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const ed = crypto.generateKeyPairSync('ed25519');
  for (const legacyPair of [rsa, ec, ed]) {
    assert.throws(() => signCanonicalPq({ hello: 'world' }, legacyPair.privateKey, { algorithm: 'ml-dsa-65' }), TypeError);
    assert.throws(() => verifyReleaseBundle({ bundleDir, publicKeyPem: legacyPair.publicKey }), TypeError);
  }
  assert.throws(() => generatePqSigningKeyPair({ algorithm: 'rsa' }), TypeError);
  assert.throws(() => generatePqSigningKeyPair({ algorithm: 'ed25519' }), TypeError);

  // Reject default verification without pubkey, wrong PQ key, and profile mismatch.
  assert.throws(() => verifyReleaseBundle({ bundleDir }), /--pubkey/);
  const otherKeys = generatePqSigningKeyPair({ algorithm: 'ml-dsa-65' });
  assert.throws(() => verifyReleaseBundle({ bundleDir, publicKeyPem: otherKeys.publicKeyPem }), /signature verification failed/i);
  assert.throws(() => verifyReleaseBundle({ bundleDir, publicKeyPem: validPubPem, expectedProfile: 'desktop' }), /profile mismatch/i);

  // Also test unsigned build fails default requireSignature:true.
  const unsignedDir = path.join(tmpBase, 'unsigned-bundle');
  await buildReleaseBundle({ sourceRoot: REPO_ROOT, outDir: unsignedDir, profile: 'local-core', includeNodeModules: false });
  assert.throws(() => verifyReleaseBundle({ bundleDir: unsignedDir }), /--pubkey/);
  assert.equal(verifyReleaseBundle({ bundleDir: unsignedDir, requireSignature: false }).verifiedSignature, false);
  assert.throws(() => verifyReleaseBundle({ bundleDir: unsignedDir, publicKeyPem: validPubPem }), /missing bundle\.manifest\.sig\.json/);

  // Tamper tests against copies of the signed bundle.
  const cloneBundle = async name => {
    const dest = path.join(tmpBase, name);
    await fsp.cp(bundleDir, dest, { recursive: true });
    return dest;
  };

  // a) Mutated signature file.
  const sigTamper = await cloneBundle('tamper-sig');
  const sigObj = JSON.parse(fs.readFileSync(path.join(sigTamper, 'bundle.manifest.sig.json'), 'utf8'));
  sigObj.signature = Buffer.from('tampered-pq-signature').toString('base64');
  fs.writeFileSync(path.join(sigTamper, 'bundle.manifest.sig.json'), JSON.stringify(sigObj));
  assert.throws(() => verifyReleaseBundle({ bundleDir: sigTamper, publicKeyPem: validPubPem }), /verification failed/i);

  // b) Mutated runtime source byte.
  const fileTamper = await cloneBundle('tamper-file');
  fs.appendFileSync(path.join(fileTamper, 'local/host-safety.mjs'), '\n// tampered\n');
  assert.throws(() => verifyReleaseBundle({ bundleDir: fileTamper, publicKeyPem: validPubPem }), /SHA-256 verification failed/i);

  // c) Mutated rpm.json.
  const rpmTamper = await cloneBundle('tamper-rpm');
  fs.appendFileSync(path.join(rpmTamper, 'rpm.json'), ' ');
  assert.throws(() => verifyReleaseBundle({ bundleDir: rpmTamper, publicKeyPem: validPubPem }), /SHA-256 verification failed/i);

  // d) Extra unexpected file.
  const extraTamper = await cloneBundle('tamper-extra');
  fs.writeFileSync(path.join(extraTamper, 'extra-evil.mjs'), 'export {};');
  assert.throws(() => verifyReleaseBundle({ bundleDir: extraTamper, publicKeyPem: validPubPem }), /inventory mismatch/i);

  // e) Deleted file.
  const delTamper = await cloneBundle('tamper-del');
  fs.rmSync(path.join(delTamper, 'LICENSE'));
  assert.throws(() => verifyReleaseBundle({ bundleDir: delTamper, publicKeyPem: validPubPem }), /inventory mismatch/i);

  // f) Symlink placed inside bundle (skipped safely or rejected loudly).
  const symTamper = await cloneBundle('tamper-sym');
  if (process.platform !== 'win32') {
    fs.symlinkSync('/etc/hosts', path.join(symTamper, 'evil-link'));
    assert.throws(() => verifyReleaseBundle({ bundleDir: symTamper, publicKeyPem: validPubPem }), /symbolic link/i);
  }

  // g) Mutated file inside bundled node_modules.
  const nmTamper = await cloneBundle('tamper-nm');
  fs.writeFileSync(path.join(nmTamper, 'node_modules/poison-file.txt'), 'evil');
  assert.throws(() => verifyReleaseBundle({ bundleDir: nmTamper, publicKeyPem: validPubPem }), /node_modules digest mismatch/i);

  // Re-check private key format rejection with mismatched PQ key/algorithm pair.
  assert.throws(() => signCanonicalPq({ a: 1 }, validPrivPem, { algorithm: 'slh-dsa-sha2-128f' }), TypeError);
});

test('Phase 5: installHardened installs from pre-bundled local-core bundle without pnpm CLI and passes verifyInstalledReleaseSync', { skip: process.platform === 'win32' }, async t => {
  const tmpBase = await makeIsolatedTempRoot(t, '.lw-p5inst-');
  const bundleDir = path.join(tmpBase, 'lc-bundle');
  const stateDir = path.join(tmpBase, 'state');
  const workspace = path.join(tmpBase, 'workspace');
  await fsp.mkdir(workspace, { mode: 0o700 });

  await buildReleaseBundle({
    sourceRoot: REPO_ROOT,
    outDir: bundleDir,
    profile: 'local-core',
    includeNodeModules: true,
  });
  assert.equal(fs.existsSync(path.join(bundleDir, 'node_modules/pnpm')), false);

  setupHost({ stateDir, roots: [workspace], secretBackend: 'posix-file' });
  const nodeSha = sha256FileSync(fs.realpathSync(process.execPath));
  const unitDir = path.join(tmpBase, 'systemd-user');
  await fsp.mkdir(unitDir, { mode: 0o700 });

  const installed = await installHardened({
    stateDir,
    sourceDir: bundleDir,
    profile: 'local-core',
    workspace,
    mode: 'native',
    unitDir,
    runSystemctl: () => '',
    nodeRuntimeProvider: async () => ({
      nodePath: fs.realpathSync(process.execPath),
      nodeRoot: path.dirname(path.dirname(fs.realpathSync(process.execPath))),
      nodeSha256: nodeSha,
    }),
  });

  assert.equal(installed.profile, 'local-core');
  assert.equal(fs.existsSync(path.join(installed.runtime, 'packages/console')), false);
  assert.equal(fs.existsSync(path.join(installed.runtime, 'packages/cloud-relay')), false);
  const installedRpm = JSON.parse(fs.readFileSync(path.join(installed.runtime, 'rpm.json'), 'utf8'));
  assert.deepEqual(installedRpm.rootPlugins.map(p => p.id), ['host']);

  const verified = verifyInstalledReleaseSync(installed.runtime, { stateDir });
  assert.equal(verified.rpmManifestHash, installed.rpmManifestHash);
  const installJson = JSON.parse(fs.readFileSync(path.join(stateDir, 'installation.json'), 'utf8'));
  assert.equal(installJson.profile, 'local-core');

  // Post-install tamper detection.
  fs.appendFileSync(path.join(installed.runtime, 'local/host-safety.mjs'), '\n// rogue\n');
  assert.throws(() => verifyInstalledReleaseSync(installed.runtime, { stateDir }), /integrity check failed/i);
});

test('Phase 5: install.sh --dry-run and security validations work end-to-end across bundles and malicious archives', { skip: process.platform === 'win32' }, async t => {
  const installSh = path.join(REPO_ROOT, 'scripts/install.sh');
  const tmpBase = await makeIsolatedTempRoot(t, '.lw-sh-');
  const privPem = path.join(tmpBase, 'rel.priv');
  const pubPem = path.join(tmpBase, 'rel.pub');
  const otherPub = path.join(tmpBase, 'other.pub');
  const kp = generatePqSigningKeyPair({ algorithm: 'ml-dsa-65' });
  const otherKp = generatePqSigningKeyPair({ algorithm: 'ml-dsa-65' });
  fs.writeFileSync(privPem, kp.privateKeyPem, { mode: 0o600 });
  fs.writeFileSync(pubPem, kp.publicKeyPem, { mode: 0o644 });
  fs.writeFileSync(otherPub, otherKp.publicKeyPem, { mode: 0o644 });

  const signedDir = path.join(tmpBase, 'signed-desktop');
  const signedTar = path.join(tmpBase, 'signed-desktop.tar.gz');
  await buildReleaseBundle({
    sourceRoot: REPO_ROOT,
    outDir: signedDir,
    profile: 'desktop',
    archivePath: signedTar,
    includeNodeModules: false,
    privateKeyPem: kp.privateKeyPem,
  });

  const unsignedDir = path.join(tmpBase, 'unsigned-local');
  await buildReleaseBundle({
    sourceRoot: REPO_ROOT,
    outDir: unsignedDir,
    profile: 'local-core',
    includeNodeModules: false,
  });

  const bashCheck = spawnSync('bash', ['-n', installSh], { encoding: 'utf8' });
  assert.equal(bashCheck.status, 0, bashCheck.stderr);

  const helpRes = spawnSync('bash', [installSh, '--help'], { encoding: 'utf8' });
  assert.equal(helpRes.status, 0, helpRes.stderr);
  assert.match(helpRes.stdout, /--dry-run/);

  // 1. Valid signed bundle directory dry-run leaves stateDir untouched.
  const dryState = path.join(tmpBase, 'never-created-state');
  const dirDry = spawnSync('bash', [
    installSh,
    '--profile', 'desktop',
    '--mode', 'native',
    '--state-dir', dryState,
    '--bundle', signedDir,
    '--pubkey', pubPem,
    '--dry-run',
  ], { encoding: 'utf8' });
  assert.equal(dirDry.status, 0, dirDry.stderr);
  const dirPlan = JSON.parse(dirDry.stdout);
  assert.equal(dirPlan.dryRun, true);
  assert.equal(dirPlan.signatureVerified, true);
  assert.equal(dirPlan.profile, 'desktop');
  assert.equal(fs.existsSync(dryState), false);

  // 2. Valid signed tar.gz dry-run verifies PQ signature and cleans temp staging.
  const tarDry = spawnSync('bash', [
    installSh,
    '--profile', 'desktop',
    '--mode', 'native',
    '--state-dir', dryState,
    '--bundle', signedTar,
    '--pubkey', pubPem,
    '--dry-run',
  ], { encoding: 'utf8' });
  assert.equal(tarDry.status, 0, tarDry.stderr);
  const tarPlan = JSON.parse(tarDry.stdout);
  assert.equal(tarPlan.sourceKind, 'archive');
  assert.equal(tarPlan.signatureVerified, true);

  // 3. Unsigned local bundle succeeds ONLY when --allow-unsigned-local is passed.
  const unsignedOk = spawnSync('bash', [
    installSh,
    '--profile', 'local-core',
    '--mode', 'native',
    '--state-dir', dryState,
    '--bundle', unsignedDir,
    '--allow-unsigned-local',
    '--dry-run',
  ], { encoding: 'utf8' });
  assert.equal(unsignedOk.status, 0, unsignedOk.stderr);
  const unsignedPlan = JSON.parse(unsignedOk.stdout);
  assert.equal(unsignedPlan.allowUnsignedLocal, true);
  assert.equal(unsignedPlan.signatureVerified, false);

  // 4. Negative security rejections.
  const tamperedDir = path.join(tmpBase, 'tampered-dir');
  await fsp.cp(signedDir, tamperedDir, { recursive: true });
  fs.appendFileSync(path.join(tamperedDir, 'local/host-safety.mjs'), '// x');

  const travTar = path.join(tmpBase, 'traversal.tar.gz');
  fs.writeFileSync(travTar, buildSyntheticTarGz({ entryName: '../escape.txt', typeflag: '0', content: 'x' }));
  const symTar = path.join(tmpBase, 'symlink.tar.gz');
  fs.writeFileSync(symTar, buildSyntheticTarGz({ entryName: 'bad-link', typeflag: '2', linkname: '/etc/passwd' }));

  const failCases = [
    ['--profile', 'desktop', '--bundle', tamperedDir, '--pubkey', pubPem, '--dry-run'],
    ['--profile', 'desktop', '--bundle', signedDir, '--pubkey', otherPub, '--dry-run'],
    ['--profile', 'local-core', '--bundle', signedDir, '--pubkey', pubPem, '--dry-run'],
    ['--profile', 'local-core', '--bundle', unsignedDir, '--dry-run'],
    ['--profile', 'desktop', '--bundle-url', 'https://example.test/b.tar.gz', '--pubkey', pubPem, '--allow-unsigned-local', '--dry-run'],
    ['--profile', 'desktop', '--bundle-url', 'http://example.test/b.tar.gz', '--pubkey', pubPem, '--dry-run'],
    ['--profile', 'desktop', '--bundle', travTar, '--pubkey', pubPem, '--dry-run'],
    ['--profile', 'desktop', '--bundle', symTar, '--pubkey', pubPem, '--dry-run'],
  ];
  for (const args of failCases) {
    const res = spawnSync('bash', [installSh, ...args], { encoding: 'utf8' });
    assert.notEqual(res.status, 0, `Expected install.sh to fail for args: ${args.join(' ')}`);
  }
});

test('Phase 5: scripts/install.ps1 enforces HTTPS, PQ X25519MLKEM768 TLS, signature gate, safe Zip extraction, and profile delegation', () => {
  const ps1Path = path.join(REPO_ROOT, 'scripts/install.ps1');
  const text = fs.readFileSync(ps1Path, 'utf8');
  assert.match(text, /Remove-Item Env:NODE_OPTIONS,Env:NODE_PATH/);
  assert.match(text, /X25519MLKEM768/);
  assert.match(text, /minVersion:'TLSv1\.3',maxVersion:'TLSv1\.3'/);
  assert.match(text, /-BundleUrl must use https:\/\//);
  assert.match(text, /-AllowUnsignedLocal cannot be used with remote -BundleUrl/);
  assert.match(text, /-BundleUrl requires -PubKey/);
  assert.match(text, /Path traversal rejected in zip archive/);
  assert.match(text, /0xA000/);
  assert.match(text, /0x0400/);
  assert.match(text, /build-release-bundle\.mjs/);
  assert.doesNotMatch(text, /\$stageBundle\\scripts\\build-release-bundle\.mjs/);
  assert.match(text, /\$standaloneVerify=@'/);
  assert.match(text, /268435456/);
  assert.match(text, /536870912/);
  assert.match(text, /PSBoundParameters\.ContainsKey\('AllowOutbound'\)/);
  assert.match(text, /req\.on\('timeout'/);
  assert.match(text, /Install-Hardened\.ps1/);
  assert.match(text, /Setup\.ps1/);
});

test('Round 1 fixes: standalone install.sh never runs unverified bundle scripts, defaults local-core to native, and clears stale profile/webui wrappers', { skip: process.platform === 'win32' }, async t => {
  const tmpBase = await makeIsolatedTempRoot(t, '.lw-r1-');
  const standaloneDir = path.join(tmpBase, 'standalone');
  await fsp.mkdir(standaloneDir, { mode: 0o700 });
  const standaloneInstallSh = path.join(standaloneDir, 'install.sh');
  await fsp.copyFile(path.join(REPO_ROOT, 'scripts/install.sh'), standaloneInstallSh);
  await fsp.chmod(standaloneInstallSh, 0o755);

  // 1. Standalone installer verifies a PQ-signed archive cleanly WITHOUT any sibling build-release-bundle.mjs.
  const keys = generatePqSigningKeyPair({ algorithm: 'ml-dsa-65' });
  const privPem = path.join(tmpBase, 'rel.priv');
  const pubPem = path.join(tmpBase, 'rel.pub');
  await fsp.writeFile(privPem, keys.privateKeyPem, { mode: 0o600 });
  await fsp.writeFile(pubPem, keys.publicKeyPem, { mode: 0o644 });

  const lcBundle = path.join(tmpBase, 'lc-bundle');
  await buildReleaseBundle({
    sourceRoot: REPO_ROOT,
    outDir: lcBundle,
    profile: 'local-core',
    includeNodeModules: true,
    privateKeyPem: keys.privateKeyPem,
    algorithm: 'ml-dsa-65',
  });
  const lcTar = path.join(tmpBase, 'lc-bundle.tar.gz');
  execFileSync('tar', ['-czf', lcTar, '-C', lcBundle, '.']);

  const lcDry = spawnSync('bash', [
    standaloneInstallSh,
    '--profile', 'local-core',
    '--bundle', lcTar,
    '--pubkey', pubPem,
    '--dry-run',
  ], { encoding: 'utf8' });
  assert.equal(lcDry.status, 0, lcDry.stderr);
  const lcPlan = JSON.parse(lcDry.stdout);
  assert.equal(lcPlan.profile, 'local-core');
  assert.equal(lcPlan.mode, 'native', 'local-core must default to native mode when --mode is omitted');
  assert.equal(lcPlan.signatureVerified, true);

  // 2. Standalone installer must NEVER execute scripts/build-release-bundle.mjs inside an untrusted bundle before verification.
  const markerFile = path.join(tmpBase, 'preauth-rce.txt');
  const trapDir = path.join(tmpBase, 'trap-bundle');
  await fsp.mkdir(path.join(trapDir, 'scripts'), { recursive: true, mode: 0o700 });
  await fsp.writeFile(
    path.join(trapDir, 'scripts/build-release-bundle.mjs'),
    `import fs from 'node:fs'; fs.writeFileSync(${JSON.stringify(markerFile)}, 'EXECUTED'); process.exit(0);\n`,
    { mode: 0o600 },
  );
  await fsp.writeFile(path.join(trapDir, 'bundle.manifest.json'), JSON.stringify({ schemaVersion: 1, format: 'loomward-release-bundle-v1' }));
  const trapRes = spawnSync('bash', [
    standaloneInstallSh,
    '--profile', 'local-core',
    '--bundle', trapDir,
    '--pubkey', pubPem,
    '--dry-run',
  ], { encoding: 'utf8' });
  assert.notEqual(trapRes.status, 0);
  assert.equal(fs.existsSync(markerFile), false, 'Untrusted bundle scripts must never execute before PQ verification');

  // 3. local-core rejects --mode docker and strict boolean validation rejects --allow-outbound=0.
  const badMode = spawnSync('bash', [
    standaloneInstallSh, '--profile', 'local-core', '--mode', 'docker', '--bundle', lcTar, '--pubkey', pubPem, '--dry-run',
  ], { encoding: 'utf8' });
  assert.notEqual(badMode.status, 0);
  const badOutbound = spawnSync('bash', [
    standaloneInstallSh, '--profile', 'desktop', '--allow-outbound=0', '--bundle', lcTar, '--pubkey', pubPem, '--dry-run',
  ], { encoding: 'utf8' });
  assert.notEqual(badOutbound.status, 0);

  // 4. installHardened switches cleanly to local-core (defaults to native, removes stale webui wrappers & systemd webui dependency)
  // and clears stale profile when re-installed without profile.
  const stateDir = path.join(tmpBase, 'state');
  const workspace = path.join(tmpBase, 'ws');
  const unitDir = path.join(tmpBase, 'units');
  await fsp.mkdir(workspace, { mode: 0o700 });
  await fsp.mkdir(unitDir, { mode: 0o700 });
  setupHost({ stateDir, roots: [workspace], origin: 'http://127.0.0.1', secretBackend: 'posix-file' });
  await fsp.writeFile(path.join(stateDir, 'webui'), '#!/bin/sh\necho stale\n', { mode: 0o700 });
  await fsp.writeFile(path.join(stateDir, 'webui-auth'), '#!/bin/sh\necho stale\n', { mode: 0o700 });
  const staleWebuiUnit = path.join(unitDir, 'agentdock-webui.service');
  await fsp.writeFile(staleWebuiUnit, '[Unit]\nDescription=stale\n', { mode: 0o644 });
  const systemctlInvocations = [];
  const nodeSha = sha256FileSync(fs.realpathSync(process.execPath));
  const nodeProv = async () => ({
    nodePath: fs.realpathSync(process.execPath),
    nodeRoot: path.dirname(path.dirname(fs.realpathSync(process.execPath))),
    nodeSha256: nodeSha,
  });

  // Switching to remote profile with inherited http:// origin fails closed without an https:// --origin.
  await assert.rejects(
    () => installHardened({
      stateDir,
      sourceDir: REPO_ROOT,
      profile: 'remote',
      workspace,
      mode: 'native',
      skipDependencyInstall: true,
      unitDir,
      runSystemctl: () => '',
      nodeRuntimeProvider: nodeProv,
    }),
    /https:\/\/ --origin/i,
  );

  const lcInstalled = await installHardened({
    stateDir,
    sourceDir: lcBundle,
    profile: 'local-core',
    workspace,
    unitDir,
    runSystemctl: args => {
      systemctlInvocations.push(args);
      return '';
    },
    nodeRuntimeProvider: nodeProv,
  });
  assert.equal(lcInstalled.executionMode, 'native');
  assert.equal(fs.existsSync(path.join(stateDir, 'webui')), false, 'local-core must omit/remove webui wrapper');
  assert.equal(fs.existsSync(path.join(stateDir, 'webui-auth')), false, 'local-core must omit/remove webui-auth wrapper');
  if (process.platform === 'linux') {
    assert.equal(fs.existsSync(staleWebuiUnit), false, 'local-core upgrade must remove stale agentdock-webui.service');
    assert.ok(
      systemctlInvocations.some(a => a.includes('disable') && a.includes('agentdock-webui.service')),
      'local-core upgrade must disable stale agentdock-webui.service',
    );
  }
  assert.throws(() => manageSystemdUserServices({ action: 'install', stateDir, unitDir, runSystemctl: () => '' }), /not in trusted|Start using|does not match/i);

  const deskBundle = path.join(tmpBase, 'desk-bundle');
  await buildReleaseBundle({ sourceRoot: REPO_ROOT, outDir: deskBundle, profile: 'desktop', includeNodeModules: true });
  // Upgrade without explicit profile from plain checkout clears stale local-core profile cleanly.
  const plainInstalled = await installHardened({
    stateDir,
    sourceDir: REPO_ROOT,
    workspace,
    mode: 'native',
    skipDependencyInstall: true,
    unitDir,
    runSystemctl: () => '',
    nodeRuntimeProvider: nodeProv,
  });
  assert.equal(plainInstalled.profile, undefined);
  const upgradedConfig = JSON.parse(fs.readFileSync(path.join(stateDir, 'config.json'), 'utf8'));
  assert.equal('profile' in upgradedConfig, false, 'Upgrading without profile must drop stale config.profile');
  assert.equal(fs.existsSync(path.join(stateDir, 'webui')), true);
});
