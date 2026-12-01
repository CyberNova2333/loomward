// SPDX-License-Identifier: AGPL-3.0-only
// This file is part of LoomWard (织盾) and is licensed under GNU AGPLv3 with Additional Terms (see LICENSE and LICENSE-ADDITIONAL_TERMS-zh-CN.md; ref: LICENSE-ADDITIONAL_TERMS-en.md).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { parsePreviewArgs, startPreviewConsole } from '../scripts/preview-console.mjs';

test('parsePreviewArgs handles --port <n>, --port=<n>, --help, and rejects invalid/unknown args', () => {
  assert.deepEqual(parsePreviewArgs([]), { consolePort: 0, help: false });
  assert.deepEqual(parsePreviewArgs(['--port', '18797']), { consolePort: 18797, help: false });
  assert.deepEqual(parsePreviewArgs(['--port=18798']), { consolePort: 18798, help: false });
  assert.deepEqual(parsePreviewArgs(['--port=0']), { consolePort: 0, help: false });
  assert.deepEqual(parsePreviewArgs(['--help']), { consolePort: 0, help: true });
  assert.deepEqual(parsePreviewArgs(['-h']), { consolePort: 0, help: true });

  for (const badArgs of [
    ['--port'],
    ['--port='],
    ['--port', '-1'],
    ['--port', '65536'],
    ['--port', 'abc'],
    ['--port=18797.5'],
    ['--unknown-flag'],
    ['positional'],
  ]) {
    assert.throws(() => parsePreviewArgs(badArgs), Error, `Expected rejection for ${JSON.stringify(badArgs)}`);
  }
});

test('startPreviewConsole cleans up temporary base directory when daemon startup fails', async t => {
  const parent = await fs.mkdtemp(path.join(os.homedir(), '.lw-preview-fail-parent-'));
  await fs.chmod(parent, 0o700);
  t.after(() => fs.rm(parent, { recursive: true, force: true }));

  await assert.rejects(
    () => startPreviewConsole({
      tempParentDir: parent,
      daemonStarter: async () => {
        throw new Error('simulated daemon boot failure');
      },
    }),
    /simulated daemon boot failure/,
  );

  const remaining = await fs.readdir(parent);
  assert.deepEqual(remaining, [], 'Temporary .loomward-preview-* directory must be cleaned up on startup failure');
});

test('startPreviewConsole boots offline loopback preview with antileak mounted and mock probes isolated', async t => {
  const parent = await fs.mkdtemp(path.join(os.homedir(), '.lw-preview-ok-parent-'));
  await fs.chmod(parent, 0o700);
  t.after(() => fs.rm(parent, { recursive: true, force: true }));

  let capturedOpts = null;
  const { startLoomWardDaemon } = await import('../packages/host/src/daemon.mjs');
  const preview = await startPreviewConsole({
    consolePort: 0,
    tempParentDir: parent,
    daemonStarter: async opts => {
      capturedOpts = opts;
      return startLoomWardDaemon(opts);
    },
  });
  t.after(() => preview.stop());

  assert.ok(preview.url.startsWith('http://127.0.0.1:'));
  assert.equal(capturedOpts.consoleConfig.requirePrivateState, process.platform !== 'win32');
  assert.equal(typeof capturedOpts.consoleConfig.mcpProber, 'function');
  assert.equal(typeof capturedOpts.consoleConfig.gatewayProbe, 'function');
  assert.equal(typeof capturedOpts.consoleConfig.dockerProbe, 'function');
  assert.equal(typeof capturedOpts.consoleConfig.systemdProbe, 'function');

  // Offline mock probes must not spawn commands or perform network calls.
  const mcpProbe = await capturedOpts.consoleConfig.mcpProber({ transport: 'stdio', command: '/bin/sh', args: ['-c', 'echo rce'] });
  assert.equal(mcpProbe.ok, false);
  const gwProbe = await capturedOpts.consoleConfig.gatewayProbe('https://preview.example.test');
  assert.equal(gwProbe.reachable, false);
  const dockerProbe = await capturedOpts.consoleConfig.dockerProbe({}, preview.stateDir);
  assert.equal(dockerProbe.dockerOk, false);
  const sysdProbe = await capturedOpts.consoleConfig.systemdProbe();
  assert.equal(sysdProbe.supported, false);

  // plugins/antileak must be mounted automatically because preview seeds antileak policy & cache.
  assert.equal(preview.daemon.control.units().some(u => u.id === 'antileak'), true);

  // Live preview HTTP server responds on loopback.
  const authRes = await fetch(`${preview.url}/api/auth/state`);
  assert.equal(authRes.status, 200);
  const authJson = await authRes.json();
  assert.equal(authJson.authenticated, true);
  assert.equal(authJson.previewMode, true);

  // Stopping preview cleans up temporary base directory.
  const baseDir = preview.base;
  await preview.stop();
  await assert.rejects(() => fs.access(baseDir));
});
