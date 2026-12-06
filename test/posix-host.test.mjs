// SPDX-License-Identifier: AGPL-3.0-only
// This file is part of AgentDock Bridge and is licensed under GNU AGPLv3 with Additional Terms (see LICENSE and LICENSE-ADDITIONAL_TERMS-zh-CN.md; ref: LICENSE-ADDITIONAL_TERMS-en.md).
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import childProcess from 'node:child_process';
import { issueSetupTicketSync } from '../local/webui-auth.mjs';
import { syncBuiltinESMExports } from 'node:module';
import { promisify } from 'node:util';
import { EventEmitter } from 'node:events';
import { PassThrough, Writable } from 'node:stream';
import {
  assertPlainLocalPath,
  assertWriteProtectedPath,
  assertPrivateState,
  assertPrivateFile,
  assertTrustedBinary,
  assertPinnedNode,
  assertConnectorStopped,
  clearNodeOverrides,
  getProcessIdentity,
  findOwnedProcess,
  sha256FileSync,
} from '../local/host-safety.mjs';
import {
  SECRET_META_FILE,
  SECRET_DATA_FILE,
  SECRET_NEXT_FILE,
  createSecrets,
  exportSecretsSync,
  rotateSecretsSync,
  resolveSecretBackend,
} from '../local/host-secrets.mjs';
import { NODE_DISTRIBUTIONS, getDistribution } from '../local/node-toolchains.mjs';
import { loadSecrets, proxyCandidates } from '../local/connector.mjs';
import { defaultDockerContext, hostContainerIds, isCaseInsensitiveHost } from '../local/sandbox.mjs';
import { parseChildId } from '../container/runner.mjs';
import { verifyInstalledReleaseSync, signCanonicalPq, verifyCanonicalPq } from '../local/release-integrity.mjs';
import { setupHost, installHardened, startConnector, stopConnector, statusConnector, renderSystemdUnits } from '../scripts/host-cli.mjs';

const posix = process.platform !== 'win32';

async function homeFixture(t) {
  const base = await fs.mkdtemp(path.join(os.homedir(), '.ad-posix-'));
  await fs.chmod(base, 0o700);
  t.after(async () => {
    assert.equal(path.dirname(base), os.homedir());
    assert.ok(path.basename(base).startsWith('.ad-posix-'));
    await fs.rm(base, { recursive: true, force: true });
  });
  return base;
}

test('POSIX host safety enforces 0700 state, rejects symlinks, hardlinks, group/world write and checksum tampering', { skip: !posix }, async t => {
  const base = await homeFixture(t);
  const workspace = path.join(base, 'workspace');
  const state = path.join(base, 'state');
  const toolchain = path.join(base, 'toolchains');
  await Promise.all([workspace, state, toolchain].map(dir => fs.mkdir(dir, { mode: 0o700 })));

  const nodeExe = path.join(toolchain, 'node');
  await fs.copyFile(process.execPath, nodeExe);
  await fs.chmod(nodeExe, 0o755);
  const nodeSha = sha256FileSync(nodeExe);

  assert.equal(assertPrivateState(state), path.resolve(state));
  assert.equal(assertTrustedBinary(nodeExe, workspace), path.resolve(nodeExe));
  assert.equal(assertPinnedNode({ nodePath: nodeExe, nodeRoot: toolchain, nodeSha256: nodeSha, roots: [workspace] }, state), path.resolve(nodeExe));

  // World-writable / group-readable state must be rejected.
  await fs.chmod(state, 0o755);
  assert.throws(() => assertPrivateState(state), /0700/);
  await fs.chmod(state, 0o700);

  // Untrusted group-writable parent must be rejected.
  const nestedParent = path.join(base, 'shared-parent');
  const nestedChild = path.join(nestedParent, 'binary');
  await fs.mkdir(nestedParent);
  await fs.chmod(nestedParent, 0o775);
  await fs.writeFile(nestedChild, '#!/bin/sh\n', { mode: 0o755 });
  assert.throws(() => assertWriteProtectedPath(nestedChild), /writable by an untrusted/);
  await fs.chmod(nestedParent, 0o700);
  assert.equal(assertTrustedBinary(nestedChild, workspace), path.resolve(nestedChild));

  // Symlinked state path must be rejected.
  const symlinkState = path.join(base, 'state-link');
  await fs.symlink(state, symlinkState);
  assert.throws(() => assertPlainLocalPath(symlinkState), /symbolic links/);
  await fs.unlink(symlinkState);

  // Hard-linked executable must be rejected.
  const alias = path.join(workspace, 'node-alias');
  await fs.link(nodeExe, alias);
  assert.throws(() => assertTrustedBinary(nodeExe, workspace), /hard-link/);
  await fs.unlink(alias);

  // Checksum mismatch or outside toolchain root must be rejected.
  assert.throws(() => assertPinnedNode({ nodePath: nodeExe, nodeRoot: toolchain, nodeSha256: '0'.repeat(64), roots: [workspace] }, state), /integrity/);
  assert.throws(() => assertPinnedNode({ nodePath: nestedChild, nodeRoot: toolchain, nodeSha256: sha256FileSync(nestedChild), roots: [workspace] }, state), /inside its private/);
});

test('POSIX clearNodeOverrides strips Node and dynamic linker injection variables', { skip: !posix }, () => {
  const env = {
    PATH: '/usr/bin',
    NODE_OPTIONS: '--require /tmp/evil.js',
    NODE_PATH: '/tmp/evil',
    NODE_TLS_REJECT_UNAUTHORIZED: '0',
    NODE_EXTRA_CA_CERTS: '/tmp/ca.pem',
    LD_PRELOAD: '/tmp/evil.so',
    LD_LIBRARY_PATH: '/tmp/lib',
    DYLD_INSERT_LIBRARIES: '/tmp/evil.dylib',
    DYLD_LIBRARY_PATH: '/tmp/dylib',
    DYLD_FRAMEWORK_PATH: '/tmp/fw',
  };
  clearNodeOverrides(env);
  assert.deepEqual(env, { PATH: '/usr/bin' });
});

test('POSIX process identity detects live processes and rejects mismatched sources or recycled records', { skip: !posix }, async t => {
  const base = await homeFixture(t);
  const recordFile = path.join(base, 'proc.json');
  const me = getProcessIdentity(process.pid);
  assert.ok(me);
  assert.equal(me.pid, process.pid);
  assert.ok(me.startTime.length > 0);
  await fs.writeFile(recordFile, JSON.stringify({ ...me, source: 'unit-test-marker' }), { mode: 0o600 });
  assert.ok(findOwnedProcess(recordFile, 'unit-test-marker'));
  assert.equal(findOwnedProcess(recordFile, 'wrong-marker'), null);
  await fs.writeFile(recordFile, JSON.stringify({ ...me, startTime: '0', source: 'unit-test-marker' }), { mode: 0o600 });
  assert.equal(findOwnedProcess(recordFile, 'unit-test-marker'), null);

  await fs.writeFile(path.join(base, 'supervisor.json'), JSON.stringify({ ...me, source: 'unit-test-marker' }), { mode: 0o600 });
  assert.throws(() => assertConnectorStopped(base), /Stop the current connector/);
});

test('POSIX posix-file secrets create, load via connector.loadSecrets, and two-phase rotate safely', { skip: !posix }, async t => {
  const base = await homeFixture(t);
  const state = path.join(base, 'state');

  const created = createSecrets(state, { backend: 'file' });
  assert.equal(created.backend, 'posix-file');
  assert.equal((await fs.stat(state)).mode & 0o777, 0o700);
  assert.equal((await fs.stat(path.join(state, SECRET_DATA_FILE))).mode & 0o777, 0o600);
  assert.equal((await fs.stat(path.join(state, SECRET_META_FILE))).mode & 0o777, 0o600);

  const loaded = loadSecrets(state);
  assert.ok(loaded.bridgeToken.length >= 32);
  assert.ok(loaded.ownerPassword.length > 0);
  assert.match(loaded.ownerPasswordHash, /^pbkdf2-sha256\$100000\$/);

  // Relaxing permissions on secret file or state dir must fail closed without leaking secrets.
  await fs.chmod(path.join(state, SECRET_DATA_FILE), 0o644);
  assert.throws(() => loadSecrets(state), error => {
    assert.equal(error.message, 'Protected credential loading failed. Check the trusted local installation.');
    assert.equal(error.message.includes(loaded.bridgeToken), false);
    return true;
  });
  await fs.chmod(path.join(state, SECRET_DATA_FILE), 0o600);
  assert.deepEqual(exportSecretsSync(state), loaded);

  // Failed upload during rotation must preserve current credentials and keep secrets.next.json.
  assert.throws(() => rotateSecretsSync(state, {
    uploader: () => { throw new Error('Simulated cloud upload outage'); },
  }), /outage/);
  assert.deepEqual(loadSecrets(state), loaded);
  assert.ok(fsSync.existsSync(path.join(state, SECRET_NEXT_FILE)));

  // Subsequent retry promotes the staged next secret and archives the retired one.
  const stagedNext = JSON.parse(await fs.readFile(path.join(state, SECRET_NEXT_FILE), 'utf8'));
  let uploadedPayload;
  const rotated = rotateSecretsSync(state, {
    uploader: next => { uploadedPayload = next; },
  });
  assert.equal(rotated.rotated, true);
  assert.deepEqual(uploadedPayload, stagedNext);
  assert.deepEqual(loadSecrets(state), stagedNext);
  assert.equal(fsSync.existsSync(path.join(state, SECRET_NEXT_FILE)), false);
  const files = await fs.readdir(state);
  assert.ok(files.some(name => name.startsWith('secrets-retired-') && name.endsWith('.json')));

  // Selective field export only returns bridgeToken without owner password hashes.
  const tokenOnly = exportSecretsSync(state, { fields: ['bridgeToken'] });
  assert.deepEqual(tokenOnly, { bridgeToken: stagedNext.bridgeToken });

  // Stale next matching current must not produce a no-op rotation.
  await fs.writeFile(path.join(state, SECRET_NEXT_FILE), JSON.stringify(stagedNext), { mode: 0o600 });
  const freshRotated = rotateSecretsSync(state, {
    uploader: next => { uploadedPayload = next; },
  });
  assert.equal(freshRotated.rotated, true);
  assert.notEqual(uploadedPayload.bridgeToken, stagedNext.bridgeToken);
  assert.deepEqual(loadSecrets(state), uploadedPayload);
});

test('Linux and macOS toolchain distributions and secret backend selection follow platform rules', () => {
  for (const [platform, arch] of [['linux', 'x64'], ['linux', 'arm64'], ['darwin', 'x64'], ['darwin', 'arm64'], ['win32', 'x64']]) {
    const dist = getDistribution(platform, arch);
    assert.match(dist.sha256, /^[a-f0-9]{64}$/);
    assert.ok(NODE_DISTRIBUTIONS[`${platform}-${arch}`]);
  }
  if (process.platform === 'linux') {
    assert.throws(() => resolveSecretBackend('keychain'), /requires macOS/);
    assert.equal(resolveSecretBackend('file'), 'posix-file');
  } else if (process.platform === 'darwin') {
    assert.throws(() => resolveSecretBackend('secret-service'), /requires Linux/);
    assert.equal(resolveSecretBackend('file'), 'posix-file');
  }
});

test('proxyCandidates honors lowercase and uppercase proxy environment variables on POSIX', { skip: !posix }, () => {
  const saved = {
    HTTPS_PROXY: process.env.HTTPS_PROXY,
    https_proxy: process.env.https_proxy,
    HTTP_PROXY: process.env.HTTP_PROXY,
    http_proxy: process.env.http_proxy,
  };
  try {
    delete process.env.HTTPS_PROXY;
    delete process.env.HTTP_PROXY;
    process.env.https_proxy = 'http://127.0.0.1:8888';
    process.env.http_proxy = 'http://127.0.0.1:8889';
    const candidates = proxyCandidates();
    assert.ok(candidates.includes('http://127.0.0.1:8888'));
    assert.ok(candidates.includes('http://127.0.0.1:8889'));
    assert.equal(candidates.at(-1), null);
  } finally {
    for (const [k, v] of Object.entries(saved)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  }
});

test('sandbox defaults and container runner ID parsing handle Linux UIDs and macOS case sensitivity safely', async t => {
  assert.equal(defaultDockerContext('linux'), 'default');
  assert.equal(defaultDockerContext('darwin'), 'desktop-linux');
  assert.equal(defaultDockerContext('win32'), 'desktop-linux');
  assert.equal(isCaseInsensitiveHost('darwin'), true);
  assert.equal(isCaseInsensitiveHost('win32'), true);
  assert.equal(isCaseInsensitiveHost('linux'), false);

  assert.deepEqual(hostContainerIds('linux', () => 1005, () => 1006), { uid: 1005, gid: 1006 });
  assert.deepEqual(hostContainerIds('linux', () => 0, () => 0), { uid: 1000, gid: 1000 });
  assert.deepEqual(hostContainerIds('darwin', () => 501, () => 20), { uid: 1000, gid: 1000 });

  assert.equal(parseChildId(undefined), 1000);
  assert.equal(parseChildId('0'), 1000);
  assert.equal(parseChildId('-5'), 1000);
  assert.equal(parseChildId('70000'), 1000);
  assert.equal(parseChildId('abc'), 1000);
  assert.equal(parseChildId('1005'), 1005);

  if (!posix) return;
  const base = await homeFixture(t);
  const workspace = path.join(base, 'workspace');
  const stateDir = path.join(base, 'state');
  await fs.mkdir(workspace, { mode: 0o700 });
  await fs.mkdir(stateDir, { mode: 0o700 });
  const dockerPath = await fs.realpath(process.execPath);

  const seenCreateFlags = [];
  const originalExecFile = childProcess.execFile;
  const originalSpawn = childProcess.spawn;
  const fakeImage = `sha256:${'b'.repeat(64)}`;
  const execMock = () => { throw new Error('expected custom promisify'); };
  execMock[promisify.custom] = async (_file, args) => {
    const sub = args.slice(2);
    if (sub[0] === 'context') return { stdout: JSON.stringify([{ Endpoints: { docker: { Host: 'unix:///synthetic.sock' } } }]) };
    if (sub[0] === 'image' || sub[0] === 'ps') return { stdout: '' };
    if (sub[0] === 'create') {
      seenCreateFlags.push(sub);
      return { stdout: sub[sub.indexOf('--name') + 1] };
    }
    if (sub[0] === 'rm') return { stdout: '' };
    throw new Error(`Unexpected command: ${sub[0]}`);
  };
  const spawnMock = () => {
    const child = new EventEmitter();
    child.stdout = new PassThrough();
    child.stderr = new PassThrough();
    child.stdin = new Writable({ write(_chunk, _enc, done) { done(); } });
    child.kill = () => true;
    queueMicrotask(() => {
      child.stdout.write(JSON.stringify({ result: { content: [{ type: 'text', text: '{}' }] } }));
      child.stdout.end();
      child.stderr.end();
      child.emit('close', 0, null);
    });
    return child;
  };

  childProcess.execFile = execMock;
  childProcess.spawn = spawnMock;
  syncBuiltinESMExports();
  let runtime;
  try {
    const { createSandboxRuntime } = await import(`../local/sandbox.mjs?test=${Date.now()}`);
    runtime = await createSandboxRuntime({
      roots: [workspace],
      stateDir,
      allowExec: true,
      sandbox: { enabled: true, image: fakeImage, dockerPath },
    });
    await runtime.handleRpc({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'list_directory', arguments: {} } });
    assert.equal(seenCreateFlags.length, 1);
    const expectedIds = hostContainerIds();
    assert.ok(seenCreateFlags[0].includes(`/home/developer:rw,nosuid,nodev,size=512m,uid=${expectedIds.uid},gid=${expectedIds.gid},mode=700`));

    // Simulate non-1000 Linux UID/GID to verify dynamic ID propagation flags.
    if (process.platform === 'linux') {
      seenCreateFlags.length = 0;
      const origGetUid = process.getuid;
      const origGetGid = process.getgid;
      process.getuid = () => 1005;
      process.getgid = () => 1006;
      try {
        const nonDefaultRuntime = await createSandboxRuntime({
          roots: [workspace],
          stateDir,
          allowExec: true,
          sandbox: { enabled: true, image: fakeImage, dockerPath },
        });
        await nonDefaultRuntime.handleRpc({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'list_directory', arguments: {} } });
        await nonDefaultRuntime.close();
      } finally {
        process.getuid = origGetUid;
        process.getgid = origGetGid;
      }
      assert.equal(seenCreateFlags.length, 1);
      assert.ok(seenCreateFlags[0].includes('/home/developer:rw,nosuid,nodev,size=512m,uid=1005,gid=1006,mode=700'));
      assert.ok(seenCreateFlags[0].includes('AGENTDOCK_CHILD_UID=1005'));
      assert.ok(seenCreateFlags[0].includes('AGENTDOCK_CHILD_GID=1006'));
    }
  } finally {
    await runtime?.close();
    childProcess.execFile = originalExecFile;
    childProcess.spawn = originalSpawn;
    syncBuiltinESMExports();
  }
});

test('native protected installs preserve roots and service grants across upgrades without probing Docker', { skip: !posix }, async t => {
  const base = await homeFixture(t);
  const workspace = path.join(base, 'projects'), extra = path.join(base, 'data'), stateDir = path.join(base, 'state');
  const nodeRoot = path.join(base, 'node');
  for (const dir of [workspace, extra, nodeRoot]) await fs.mkdir(dir, { mode: 0o700 });
  const nodePath = path.join(nodeRoot, 'node');
  await fs.copyFile(process.execPath, nodePath);
  await fs.chmod(nodePath, 0o755);
  const nodeSha256 = sha256FileSync(nodePath);
  const configFile = path.join(stateDir, 'config.json');
  const getConfig = async () => JSON.parse(await fs.readFile(configFile, 'utf8'));
  const unitDir = path.join(base, 'systemd-units');
  const reloads = [];
  const options = {
    unitDir, runSystemctl: args => reloads.push(args), stateDir, skipDependencyInstall: true,
    nodeRuntimeProvider: async () => ({ nodePath, nodeRoot, nodeSha256 }),
    dockerInspector: () => assert.fail('Native installation must not require Docker.'),
  };
  setupHost({ stateDir, roots: [workspace], origin: 'http://127.0.0.1:1', secretBackend: 'file' });
  await assert.rejects(installHardened({ ...options, mode: 'native' }), /explicit --workspace/);
  for (const root of [os.homedir(), path.parse(base).root, stateDir, nodeRoot]) {
    await assert.rejects(installHardened({ ...options, mode: 'native', workspace, extraWorkspaces: [root] }), /exclude|overlap/);
  }
  await assert.rejects(installHardened({ ...options, mode: 'native', workspace, serviceNames: ['--all'] }), /native service name/);
  await assert.rejects(installHardened({ ...options, mode: 'native', workspace, allowOutbound: true }), /only to Docker/);
  await assert.rejects(installHardened({ ...options, mode: 'docker', workspace, extraWorkspaces: [extra] }), /one workspace/);
  const installed = await installHardened({ ...options, mode: 'native', workspace, extraWorkspaces: [extra] });
  const first = await getConfig();
  assert.equal(first.executionMode, 'native');
  assert.deepEqual(first.roots, [workspace, extra]);
  assert.deepEqual(first.sandbox, { enabled: false });
  assert.deepEqual(first.nativeServices, []);
  assert.equal(first.allowExec, false);
  assert.equal(first.requireLocalApproval, true);
  assert.equal(installed.image, undefined);
  const manifest = JSON.parse(await fs.readFile(installed.runtime + '.installation.json', 'utf8'));
  assert.equal(manifest.executionMode, 'native');
  assert.deepEqual(manifest.roots, first.roots);
  assert.equal(manifest.sha256['local/connector.mjs'], sha256FileSync(path.join(installed.runtime, 'local', 'connector.mjs')));
  // Boot the actual frozen native release with the signal file already set for orderly shutdown.
  const pnpmCli = path.resolve(import.meta.dirname, '../node_modules/pnpm/bin/pnpm.mjs');
  const run = promisify(childProcess.execFile);
  await run(nodePath, [pnpmCli, 'install', '--offline', '--frozen-lockfile', '--prod', '--ignore-scripts'], {
    cwd: installed.runtime, timeout: 60000,
  });
  const stopRequest = path.join(stateDir, 'stop.request');
  await fs.writeFile(stopRequest, '', { mode: 0o600 });
  try {
    await run(nodePath, [path.join(installed.runtime, 'local/connector.mjs'), stateDir], { timeout: 15000 });
  } finally { await fs.rm(stopRequest, { force: true }); }
  const status = JSON.parse(childProcess.execFileSync(path.join(stateDir, 'status'), { encoding: 'utf8' }));
  assert.equal(status.connectorAlive, false);
  const nativeUnits = renderSystemdUnits({ stateDir, executionMode: 'native' });
  assert.doesNotMatch(nativeUnits.bridgeUnit + nativeUnits.webuiUnit, /sg docker/);

  await installHardened({ ...options, serviceNames: ['game.service'] });
  const granted = await getConfig();
  assert.deepEqual(granted.nativeServices, ['game.service']);
  assert.deepEqual(granted.roots, [workspace, extra]);
  assert.equal(granted.allowExec, true);
  await fs.writeFile(configFile, JSON.stringify({ ...granted, allowExec: false }));
  await installHardened(options);
  assert.deepEqual((await getConfig()).nativeServices, ['game.service']);
  assert.equal((await getConfig()).allowExec, false);
  await installHardened({ ...options, serviceNames: [] });
  assert.deepEqual((await getConfig()).nativeServices, []);
  const docker = path.join(base, 'fixture-docker');
  await fs.writeFile(docker, '#!/bin/sh\nexit 0\n', { mode: 0o755 });
  const inspectedImages = [];
  const dockerOptions = {
    ...options, workspace, docker, context: 'default',
    dockerInspector: (_docker, _context, image) => {
      inspectedImages.push(image);
      return { imageId: `sha256:${'d'.repeat(64)}` };
    },
  };
  const unitFiles = ['agentdock-bridge.service', 'agentdock-webui.service'].map(name => path.join(unitDir, name));
  const units = mode => Object.values(renderSystemdUnits({ stateDir, host: '::1', port: 19876, executionMode: mode })).map(text => text + '# site-specific settings\n');
  if (process.platform === 'linux') {
    await fs.mkdir(unitDir, { mode: 0o755 });
    const original = units('native');
    await Promise.all(unitFiles.map((file, i) => fs.writeFile(file, original[i], { mode: 0o644 })));
  }
  await installHardened({ ...dockerOptions, mode: 'docker' });
  if (process.platform === 'linux') {
    assert.deepEqual(await Promise.all(unitFiles.map(file => fs.readFile(file, 'utf8'))), units('docker'));
    assert.deepEqual(reloads, [['--user', 'daemon-reload']]);
  }
  const legacy = await getConfig();
  assert.deepEqual(legacy.roots, [workspace]);
  assert.equal(legacy.executionMode, 'docker');
  delete legacy.executionMode;
  legacy.allowExec = false;
  legacy.sandbox.allowOutbound = false;
  await fs.writeFile(configFile, JSON.stringify(legacy));
  await assert.rejects(installHardened({ ...dockerOptions, dockerInspector() { throw new Error('offline Docker'); } }), /offline Docker/);
  assert.deepEqual(await getConfig(), legacy);
  await installHardened(dockerOptions);
  assert.equal((await getConfig()).executionMode, 'docker');
  assert.equal((await getConfig()).allowExec, false);
  assert.equal((await getConfig()).sandbox.allowOutbound, false);
  assert.deepEqual(inspectedImages, ['loomward-dev:2026-10-28', legacy.sandbox.image]);
  await installHardened({ ...options, mode: 'native', serviceNames: ['game.service'] });
  assert.equal((await getConfig()).allowExec, true);
  if (process.platform === 'linux') {
    assert.deepEqual(await Promise.all(unitFiles.map(file => fs.readFile(file, 'utf8'))), units('native'));
    assert.deepEqual(reloads, [['--user', 'daemon-reload'], ['--user', 'daemon-reload']]);
    const previousConfig = await getConfig();
    let attempts = 0;
    await assert.rejects(installHardened({ ...dockerOptions, mode: 'docker', runSystemctl() {
      if (++attempts === 1) throw new Error('test reload failure');
    } }), /test reload failure/);
    assert.equal(attempts, 2);
    assert.deepEqual(await getConfig(), previousConfig);
    assert.deepEqual(await Promise.all(unitFiles.map(file => fs.readFile(file, 'utf8'))), units('native'));
  }

});

test('POSIX host-cli setup and hardened install produce 0700 wrappers and reject untrusted workspace runs', { skip: !posix }, async t => {
  const base = await homeFixture(t);
  const workspace = path.join(base, 'workspace');
  const stateDir = path.join(base, 'state');
  const toolchain = path.join(base, 'toolchains');
  await fs.mkdir(workspace, { mode: 0o700 });
  await fs.mkdir(toolchain, { mode: 0o700 });

  const fakeDocker = path.join(base, 'fake-docker');
  await fs.writeFile(fakeDocker, '#!/bin/sh\necho ok\n', { mode: 0o755 });
  const fakeNode = path.join(toolchain, 'node');
  await fs.copyFile(process.execPath, fakeNode);
  await fs.chmod(fakeNode, 0o755);
  const fakeNodeSha = sha256FileSync(fakeNode);
  const fakeImage = `sha256:${'c'.repeat(64)}`;

  const setup = setupHost({
    stateDir,
    roots: [workspace],
    origin: 'https://bridge.example.test',
    secretBackend: 'file',
  });
  assert.equal(setup.secretBackend, 'posix-file');

  const installed = await installHardened({
    stateDir,
    workspace,
    docker: fakeDocker,
    context: 'default',
    image: 'agentdock-dev:test',
    skipDependencyInstall: true,
    nodeRuntimeProvider: async () => ({
      nodePath: fakeNode,
      nodeRoot: toolchain,
      nodeSha256: fakeNodeSha,
      version: '24.22.1',
    }),
    dockerInspector: () => ({ endpoint: 'unix:///var/run/docker.sock', imageId: fakeImage }),
  });

  assert.ok(installed.runtime.startsWith(stateDir + path.sep));
  assert.equal(installed.image, fakeImage);

  const config = JSON.parse(await fs.readFile(path.join(stateDir, 'config.json'), 'utf8'));
  assert.equal(config.sourceRoot, installed.runtime);
  assert.equal(config.allowExec, true);
  assert.equal(config.sandbox.dockerPath, await fs.realpath(fakeDocker));
  assert.equal(config.sandbox.context, 'default');

  // Monorepo workspace files and frozen rpm.json must be installed and hashed in installation.json.
  assert.equal(fsSync.existsSync(path.join(installed.runtime, 'pnpm-workspace.yaml')), true);
  assert.equal(fsSync.existsSync(path.join(installed.runtime, 'packages', 'kernel', 'src', 'boot.mjs')), true);
  assert.equal(fsSync.existsSync(path.join(installed.runtime, 'plugins', 'mcp-hub', 'src', 'index.mjs')), true);
  assert.equal(fsSync.existsSync(path.join(installed.runtime, 'packages', 'kernel', 'test')), false);
  const rpmPath = path.join(installed.runtime, 'rpm.json');
  const rpmDoc = JSON.parse(await fs.readFile(rpmPath, 'utf8'));
  assert.equal(rpmDoc.format, 1);
  assert.deepEqual(rpmDoc.rootPlugins.map(p => p.id).sort(), ['cloud-relay', 'console', 'host', 'sandbox']);
  const installationDoc = JSON.parse(await fs.readFile(path.join(stateDir, 'installation.json'), 'utf8'));
  assert.equal(installationDoc.rpmManifestHash, rpmDoc.manifestHash);
  assert.equal(installationDoc.sha256['rpm.json'], sha256FileSync(rpmPath));
  assert.equal(installationDoc.sha256['pnpm-workspace.yaml'], sha256FileSync(path.join(installed.runtime, 'pnpm-workspace.yaml')));

  for (const name of ['start', 'stop', 'status', 'approve', 'password']) {
    const wrapper = path.join(stateDir, name);
    const stat = await fs.stat(wrapper);
    assert.equal(stat.mode & 0o777, 0o700);
    const text = await fs.readFile(wrapper, 'utf8');
    assert.match(text, /unset NODE_OPTIONS/);
    assert.match(text, /LD_PRELOAD/);
    assert.match(text, /DYLD_INSERT_LIBRARIES/);
  }

  // Attempting to start/status from the git repo source copy instead of installed runtime must be rejected.
  assert.throws(() => startConnector({ stateDir }), /protected launcher/);
  const status = await statusConnector({ stateDir, probeHealth: false });
  assert.equal(status.supervisorAlive, false);
  assert.equal(status.connectorAlive, false);

  // Run stopConnector when stopped returns clean confirmation.
  const stopped = await stopConnector({ stateDir });
  assert.equal(stopped.stopped, true);
});

test('POSIX supervisor start, status, single-instance lock, and graceful stop work via generated launchers', { skip: !posix, timeout: 90000 }, async t => {
  const execFile = promisify(childProcess.execFile);
  const base = await homeFixture(t);
  const workspace = path.join(base, 'workspace');
  const stateDir = path.join(base, 'st');
  const toolchain = path.join(base, 'tc');
  await fs.mkdir(workspace, { mode: 0o700 });
  await fs.mkdir(toolchain, { mode: 0o700 });

  const fakeNode = path.join(toolchain, 'node');
  await fs.copyFile(process.execPath, fakeNode);
  await fs.chmod(fakeNode, 0o755);
  const fakeNodeSha = sha256FileSync(fakeNode);

  // Create a mock docker executable that passes context/image/ps probes cleanly.
  const fakeDocker = path.join(base, 'docker');
  await fs.writeFile(fakeDocker, `#!/bin/sh
case "$3" in
  context) echo '[{"Endpoints":{"docker":{"Host":"unix:///var/run/docker.sock"}}}]' ;;
  image) echo "sha256:${'d'.repeat(64)}" ;;
  ps) echo "" ;;
  *) exit 0 ;;
esac
`, { mode: 0o755 });

  setupHost({ stateDir, roots: [workspace], origin: 'http://127.0.0.1:1', secretBackend: 'file' });
  const options = {
    stateDir,
    workspace,
    docker: fakeDocker,
    context: 'default',
    image: 'agentdock-dev:test',
    skipDependencyInstall: true,
    nodeRuntimeProvider: async () => ({
      nodePath: fakeNode,
      nodeRoot: toolchain,
      nodeSha256: fakeNodeSha,
      version: '24.22.1',
    }),
    dockerInspector: () => ({ endpoint: 'unix:///var/run/docker.sock', imageId: `sha256:${'d'.repeat(64)}` }),
  };
  const installed = await installHardened(options);

  // Simulate an installation predating per-release manifests and stable dispatch.
  const configFile = path.join(stateDir, 'config.json');
  const existing = JSON.parse(await fs.readFile(configFile));
  existing.allowExec = false;
  existing.webuiPort = 19001;
  existing.sandbox.allowOutbound = false;
  await fs.writeFile(configFile, JSON.stringify(existing));
  const originalConfig = await fs.readFile(configFile);
  const originalManifest = await fs.readFile(path.join(stateDir, 'installation.json'));
  await fs.unlink(installed.runtime + '.installation.json');
  await fs.writeFile(path.join(stateDir, 'start'), `#!/bin/sh\nexec "${fakeNode}" "${installed.runtime}/scripts/host-cli.mjs" start --state-dir "${stateDir}" "$@"\n`);
  const policyFiles = [SECRET_META_FILE, SECRET_DATA_FILE, 'capabilities.json', 'webui-auth.json', 'approvals/fixture.request.json'];
  await fs.mkdir(path.join(stateDir, 'approvals'), { recursive: true, mode: 0o700 });
  issueSetupTicketSync(stateDir, { workspaceRoots: [workspace], passkeyDetector: () => ({ supported: false }) });
  await fs.writeFile(path.join(stateDir, 'approvals/fixture.request.json'), '{}', { mode: 0o600 });
  const hashes = () => policyFiles.map(file => sha256FileSync(path.join(stateDir, file)));
  const before = hashes();
  for (const target of ['status', 'installation.json', 'config.json']) {
    const rename = fsSync.renameSync;
    const fault = t.mock.method(fsSync, 'renameSync', (src, dst) => {
      if (dst === path.join(stateDir, target)) throw new Error('fixture publication interruption');
      return rename(src, dst);
    });
    try { await assert.rejects(installHardened(options), /fixture publication interruption/); }
    finally { fault.mock.restore(); }
    assert.deepEqual(await fs.readFile(configFile), originalConfig);
    assert.deepEqual(hashes(), before);
  }
  assert.deepEqual(await fs.readFile(installed.runtime + '.installation.json'), originalManifest);

  // Install the same workspace graph the private release uses, from the local pnpm store.
  const pnpmCli = path.resolve(import.meta.dirname, '../node_modules/pnpm/bin/pnpm.mjs');
  await execFile(process.execPath, [pnpmCli, 'install', '--offline', '--frozen-lockfile', '--prod', '--ignore-scripts'], {
    cwd: installed.runtime, timeout: 60000,
  });

  // The checkout has no frozen RPM. Its foreground command must use the active private release.
  const stopRequest = path.join(stateDir, 'stop.request');
  await fs.writeFile(stopRequest, '', { mode: 0o600 });
  try {
    await execFile(process.execPath, [path.resolve(import.meta.dirname, '../local/connector.mjs'), stateDir], { timeout: 15000 });
    assert.equal(JSON.parse(await fs.readFile(path.join(stateDir, 'connector-status.json'))).online, false);
  } finally {
    await fs.rm(stopRequest, { force: true });
  }

  t.after(async () => {
    await stopConnector({ stateDir }).catch(() => {});
  });

  const startOut = await execFile(path.join(stateDir, 'start'), [], { timeout: 10000 });
  assert.match(startOut.stdout, /Start requested/);

  // Wait until both supervisor and connector process records appear and are verified alive.
  const deadline = Date.now() + 10000;
  let live;
  while (Date.now() < deadline) {
    live = await statusConnector({ stateDir, probeHealth: false });
    if (live.supervisorAlive && live.connectorAlive) break;
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  assert.equal(live.supervisorAlive, true);
  assert.equal(live.connectorAlive, true);

  // Second start invocation must recognize the active instance without spawning another.
  const secondStart = await execFile(path.join(stateDir, 'start'), [], { timeout: 10000 });
  assert.match(secondStart.stdout, /Already running/);

  // Verify the generated status launcher also reports both processes live.
  const statusCmdOut = await execFile(path.join(stateDir, 'status'), [], { timeout: 10000 });
  const statusParsed = JSON.parse(statusCmdOut.stdout);
  assert.equal(statusParsed.supervisorAlive, true);
  assert.equal(statusParsed.connectorAlive, true);

  const web = childProcess.spawn(path.join(stateDir, 'webui'), ['--port', '0'], {
    stdio: ['ignore', 'pipe', 'ignore'],
    signal: AbortSignal.timeout(30000),
  });
  const ready = new Promise((resolve, reject) => {
    let output = '';
    web.stdout.on('data', chunk => {
      output += chunk;
      const match = output.match(/listening on http:\/\/localhost:(\d+)/);
      if (match) resolve(Number(match[1]));
    });
    web.once('error', reject);
    web.once('exit', () => reject(new Error('Protected console exited before listening.')));
  });
  const closed = new Promise(resolve => web.once('close', resolve));
  try {
    const port = await ready;
    const baseUrl = `http://127.0.0.1:${port}`;
    assert.equal((await fetch(baseUrl + '/brand-icon.svg')).headers.get('content-type'), 'image/svg+xml; charset=utf-8');
    assert.equal((await fetch(baseUrl + '/api/plugin-secrets/meta')).status, 401);
  } finally {
    web.kill();
    await closed;
  }

  const stopOut = await execFile(path.join(stateDir, 'stop'), [], { timeout: 25000 });
  assert.match(stopOut.stdout, /Stopped this connector/);

  const afterStop = await statusConnector({ stateDir, probeHealth: false });
  assert.equal(afterStop.supervisorAlive, false);
  assert.equal(afterStop.connectorAlive, false);
  assert.equal(fsSync.existsSync(path.join(stateDir, 'supervisor.sock')), false);
  const retry = await installHardened(options);
  assert.notEqual(retry.runtime, installed.runtime);
  const active = JSON.parse(await fs.readFile(configFile));
  assert.equal(active.sourceRoot, retry.runtime);
  assert.equal(active.allowExec, false);
  assert.equal(active.sandbox.allowOutbound, false);
  assert.equal(active.webuiPort, 19001);
  assert.equal(JSON.parse(await fs.readFile(retry.runtime + '.installation.json')).runtime, retry.runtime);
  assert.deepEqual(hashes(), before);
});

test('R6-H1/R6-H6: sha256FileSync refuses symlinks and cloudflare API helper rejects escaping paths', { skip: !posix }, async t => {
  const base = await homeFixture(t);
  const realFile = path.join(base, 'target.bin');
  const linkFile = path.join(base, 'link.bin');
  await fs.writeFile(realFile, 'integrity-target', { mode: 0o600 });
  await fs.symlink(realFile, linkFile);
  assert.throws(() => sha256FileSync(linkFile));

  const { cloudflare } = await import('../scripts/cloudflare-api.mjs');
  await assert.rejects(() => cloudflare('//evil.example/steal'), /single "\/"/);
  await assert.rejects(() => cloudflare('/../../outside'), /escaped \/client\/v4\//);
  await assert.rejects(() => cloudflare('zones'), /single "\/"/);
});

test('Round 8 host-safety hardening: sanitizedToolEnv strips NODE_USE_ENV_PROXY & ELECTRON_RUN_AS_NODE and binary trust checks all workspace roots', { skip: !posix }, async t => {
  const { sanitizedToolEnv } = await import('../local/host-safety.mjs');
  const cleanEnv = sanitizedToolEnv({
    PATH: process.env.PATH,
    NODE_OPTIONS: '--inspect',
    NODE_USE_ENV_PROXY: '1',
    ELECTRON_RUN_AS_NODE: '1',
    HOME: process.env.HOME,
  });
  assert.equal(Object.hasOwn(cleanEnv, 'NODE_OPTIONS'), false);
  assert.equal(Object.hasOwn(cleanEnv, 'NODE_USE_ENV_PROXY'), false);
  assert.equal(Object.hasOwn(cleanEnv, 'ELECTRON_RUN_AS_NODE'), false);

  const base = await homeFixture(t);
  const ws1 = path.join(base, 'ws1');
  const ws2 = path.join(base, 'ws2');
  const state = path.join(base, 'state');
  await fs.mkdir(ws1, { mode: 0o700 });
  await fs.mkdir(ws2, { mode: 0o700 });
  await fs.mkdir(state, { mode: 0o700 });
  const binInWs2 = path.join(ws2, 'evil-tool');
  await fs.writeFile(binInWs2, '#!/bin/sh\nexit 0\n', { mode: 0o755 });
  assert.throws(() => assertTrustedBinary(binInWs2, [ws1, ws2]), /workspace/i);

  const nodeDirInWs2 = path.join(ws2, 'node-bin');
  await fs.mkdir(nodeDirInWs2, { mode: 0o700 });
  const fakeNode = path.join(nodeDirInWs2, 'node');
  await fs.writeFile(fakeNode, '#!/bin/sh\nexit 0\n', { mode: 0o755 });
  const sha = sha256FileSync(fakeNode);
  assert.throws(
    () => assertPinnedNode({ nodePath: fakeNode, nodeRoot: nodeDirInWs2, nodeSha256: sha, sourceRoot: state, roots: [ws1, ws2] }, state),
    /workspace/i,
  );
});

test('host-cli POSIX wrappers unset NODE_USE_ENV_PROXY/ELECTRON_RUN_AS_NODE and service install persists webuiPort to config.json', { skip: !posix }, async t => {
  const { pathToFileURL } = await import('node:url');
  const base = await homeFixture(t);
  const state = path.join(base, 'state');
  const workspace = path.join(base, 'workspace');
  const toolchain = path.join(base, 'toolchains');
  const unitDir = path.join(base, 'systemd-units');
  await fs.mkdir(workspace, { mode: 0o700 });
  await fs.mkdir(toolchain, { mode: 0o700 });
  await fs.mkdir(unitDir, { mode: 0o700 });

  const fakeDocker = path.join(base, 'fake-docker');
  await fs.writeFile(fakeDocker, '#!/bin/sh\necho ok\n', { mode: 0o755 });
  const fakeNode = path.join(toolchain, 'node');
  await fs.copyFile(process.execPath, fakeNode);
  await fs.chmod(fakeNode, 0o755);
  const fakeNodeSha = sha256FileSync(fakeNode);
  const fakeImage = `sha256:${'d'.repeat(64)}`;

  setupHost({ stateDir: state, roots: [workspace], origin: 'https://bridge.example.test', secretBackend: 'file' });
  const installed = await installHardened({
    stateDir: state,
    workspace,
    image: 'agentdock-dev:2026-10-28',
    docker: fakeDocker,
    context: 'default',
    skipDependencyInstall: true,
    nodeRuntimeProvider: async () => ({
      nodePath: fakeNode,
      nodeRoot: toolchain,
      nodeSha256: fakeNodeSha,
      version: '24.22.1',
    }),
    dockerInspector: () => ({ endpoint: 'unix:///var/run/docker.sock', imageId: fakeImage }),
  });

  const startWrapper = await fs.readFile(path.join(state, 'start'), 'utf8');
  assert.match(startWrapper, /\bNODE_USE_ENV_PROXY\b/);
  assert.match(startWrapper, /\bELECTRON_RUN_AS_NODE\b/);

  if (process.platform === 'linux') {
    await fs.symlink(path.resolve(import.meta.dirname, '..', 'node_modules'), path.join(installed.runtime, 'node_modules'));
    const { manageSystemdUserServices } = await import(pathToFileURL(path.join(installed.runtime, 'scripts', 'host-cli.mjs')).href);
    const systemctlCalls = [];
    const res = manageSystemdUserServices({
      action: 'install',
      stateDir: state,
      host: '127.0.0.1',
      port: 19876,
      unitDir,
      runSystemctl: args => {
        systemctlCalls.push(args);
        return '';
      },
    });
    assert.equal(res.installed, true);
    assert.equal(res.webuiPort, 19876);
    assert.equal(systemctlCalls.length, 2);
    const savedConfig = JSON.parse(await fs.readFile(path.join(state, 'config.json'), 'utf8'));
    assert.equal(savedConfig.webuiPort, 19876);

    // Round 2: invoking service enable/install without --port preserves custom persisted config.webuiPort.
    const resPreserve = manageSystemdUserServices({
      action: 'enable',
      stateDir: state,
      host: '127.0.0.1',
      unitDir,
      runSystemctl: args => {
        systemctlCalls.push(args);
        return '';
      },
    });
    assert.equal(resPreserve.webuiPort, 19876);
    const preservedConfig = JSON.parse(await fs.readFile(path.join(state, 'config.json'), 'utf8'));
    assert.equal(preservedConfig.webuiPort, 19876);
    const webuiUnit = await fs.readFile(path.join(unitDir, 'agentdock-webui.service'), 'utf8');
    assert.match(webuiUnit, /--port 19876/);
  }
});

test('verifyInstalledReleaseSync checks full installation.json hashes and signCanonicalPq enforces PQ-only algorithms', { skip: !posix }, async t => {
  const base = await homeFixture(t);
  const workspace = path.join(base, 'workspace');
  const stateDir = path.join(base, 'st');
  const toolchain = path.join(base, 'tc');
  await fs.mkdir(workspace, { mode: 0o700 });
  await fs.mkdir(toolchain, { mode: 0o700 });

  const fakeDocker = path.join(base, 'fake-docker');
  await fs.writeFile(fakeDocker, '#!/bin/sh\necho ok\n', { mode: 0o755 });
  const fakeNode = path.join(toolchain, 'node');
  await fs.copyFile(process.execPath, fakeNode);
  await fs.chmod(fakeNode, 0o755);

  setupHost({ stateDir, roots: [workspace], origin: 'https://bridge.example.test', secretBackend: 'file' });
  const installed = await installHardened({
    stateDir,
    workspace,
    docker: fakeDocker,
    context: 'default',
    image: 'agentdock-dev:test',
    skipDependencyInstall: true,
    nodeRuntimeProvider: async () => ({
      nodePath: fakeNode,
      nodeRoot: toolchain,
      nodeSha256: sha256FileSync(fakeNode),
      version: '24.22.1',
    }),
    dockerInspector: () => ({ endpoint: 'unix:///var/run/docker.sock', imageId: `sha256:${'e'.repeat(64)}` }),
  });

  const manifestCopy = await fs.readFile(path.join(installed.runtime, 'components.manifest.json'), 'utf8');
  assert.equal(JSON.parse(manifestCopy).schemaVersion, 1);

  const verified = verifyInstalledReleaseSync(installed.runtime, { stateDir });
  assert.ok(verified.fileCount > 10);

  // Unexpected extra file is rejected.
  const extraFile = path.join(installed.runtime, 'unexpected.js');
  await fs.writeFile(extraFile, '// injected\n', { mode: 0o600 });
  assert.throws(() => verifyInstalledReleaseSync(installed.runtime, { stateDir }), /file set mismatch/);
  await fs.rm(extraFile);

  // Tampering a non-RPM-entrypoint library file is caught by full installation.json hash check.
  const canonicalFile = path.join(installed.runtime, 'local', 'canonical.mjs');
  const origCanonical = await fs.readFile(canonicalFile, 'utf8');
  await fs.writeFile(canonicalFile, origCanonical + '\n// tamper\n', { mode: 0o600 });
  assert.throws(() => verifyInstalledReleaseSync(installed.runtime, { stateDir }), /integrity check failed/);
  await fs.writeFile(canonicalFile, origCanonical, { mode: 0o600 });

  // Symlink inside runtime is rejected.
  await fs.symlink(fakeNode, path.join(installed.runtime, 'evil-link'));
  assert.throws(() => verifyInstalledReleaseSync(installed.runtime, { stateDir }), /symbolic link/);
  await fs.rm(path.join(installed.runtime, 'evil-link'));

  // rpmManifestHash mismatch against installation.json is rejected.
  const rpmFile = path.join(installed.runtime, 'rpm.json');
  const origRpm = await fs.readFile(rpmFile, 'utf8');
  const fakeManifestObj = JSON.parse(await fs.readFile(installed.runtime + '.installation.json', 'utf8'));
  fakeManifestObj.sha256['rpm.json'] = sha256FileSync(rpmFile);
  fakeManifestObj.rpmManifestHash = `sha256:${'f'.repeat(64)}`;
  await fs.writeFile(installed.runtime + '.installation.json', JSON.stringify(fakeManifestObj), { mode: 0o600 });
  assert.throws(() => verifyInstalledReleaseSync(installed.runtime, { stateDir }), /does not match installation\.json/);
  await fs.writeFile(rpmFile, origRpm, { mode: 0o600 });

  // Native PQ signing helpers (ML-DSA-65 + SLH-DSA-SHA2-128f), no RSA/ECC fallback.
  for (const alg of ['ml-dsa-65', 'slh-dsa-sha2-128f']) {
    const { publicKey, privateKey } = crypto.generateKeyPairSync(alg);
    const payload = { version: 1, components: ['host', 'sandbox'] };
    const env = signCanonicalPq(payload, privateKey, { algorithm: alg });
    assert.equal(env.algorithm, alg);
    assert.equal(verifyCanonicalPq(payload, env, publicKey), true);
    assert.equal(verifyCanonicalPq({ version: 2, components: ['host'] }, env, publicKey), false);
  }
  const rsaKeys = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  assert.throws(() => signCanonicalPq({ a: 1 }, rsaKeys.privateKey, { algorithm: 'rsa' }), TypeError);
  const edKeys = crypto.generateKeyPairSync('ed25519');
  assert.throws(() => verifyCanonicalPq({ a: 1 }, { algorithm: 'ed25519', signature: 'AA==' }, edKeys.publicKey), TypeError);
});
