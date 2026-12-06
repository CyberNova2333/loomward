// SPDX-License-Identifier: AGPL-3.0-only
import assert from 'node:assert/strict';
import test from 'node:test';
import { createNativeServiceHandler, nativeServiceTools, normalizeNativeServices } from '../local/native-services.mjs';
import { BUILTIN_TOOL_SCOPES } from '../packages/shared/src/tool-protocol.mjs';
import { getToolScopes } from '../local/request-policy.mjs';
import { buildNativeTools } from '../local/native-runtime.mjs';
import { buildSandboxTools } from '../local/sandbox.mjs';

test('the published relay contract and host agree on every Docker and native tool', () => {
  const names = new Set([...buildNativeTools(['demo']), ...buildSandboxTools(true)].map(tool => tool.name));
  assert.deepEqual(new Set(Object.keys(BUILTIN_TOOL_SCOPES)), names);
  for (const name of names) assert.deepEqual(getToolScopes(name), BUILTIN_TOOL_SCOPES[name]);
});

function fixture(platform, reply, services = ['demo']) {
  const calls = [];
  const handle = createNativeServiceHandler({ platform, uid: 501, services, runner: async (file, args, options) => {
    calls.push({ file, args, options });
    return reply;
  } });
  return { calls, handle };
}

test('native catalog exposes only installed service names and rejects invalid settings or extra arguments', async () => {
  assert.deepEqual(normalizeNativeServices(['demo', 'com.example.job', 'demo']), ['demo', 'com.example.job']);
  for (const value of ['one', ['--all'], ['foo/../bar'], ['demo*'], ['name\n'], ['.hidden'], ['foo;whoami'], Array(65).fill('a')]) {
    assert.throws(() => normalizeNativeServices(value));
  }
  assert.deepEqual(nativeServiceTools([]).map(t => t.name), ['list_processes']);
  const allowlist = ['demo'];
  const { calls, handle } = fixture('linux', '', allowlist);
  const tools = nativeServiceTools(allowlist);
  assert.deepEqual(tools.map(t => t.name), ['list_processes', 'service_status', 'start_service', 'stop_service']);
  for (const tool of tools.slice(1)) assert.deepEqual(tool.inputSchema.properties.name.enum, ['demo']);
  allowlist.push('changed');
  for (const name of ['changed', '--all', '*', 'Demo', 'missing', 'demo\n', {}, null]) {
    await assert.rejects(handle('start_service', { name }), /registered/);
  }
  await assert.rejects(handle('list_processes', { pid: 123 }), /arguments/);
  await assert.rejects(handle('stop_service', { name: 'demo', pid: 12 }), /registered/);
  await assert.rejects(handle('stop_service', { name: 'demo', force: true }), /registered/);
  await assert.rejects(handle('kill', { name: 'demo' }), /Unknown/);
  assert.equal(calls.length, 0);
});

test('process inventory selects process IDs and names, strips paths and bounds the returned count', async () => {
  const text = Array.from({ length: 130 }, (_, i) => `${i + 1} /private/dir/process${i + 1}`).join('\n');
  for (const platform of ['linux', 'darwin', 'win32']) {
    const { calls, handle } = fixture(platform, text);
    const result = await handle('list_processes');
    assert.equal(result.processes.length, 128);
    assert.deepEqual(result.processes[0], { pid: 1, name: 'process1' });
    assert.equal(result.truncated, true);
    const next = await handle('list_processes', { after_pid: result.next_after_pid });
    assert.deepEqual(next.processes.map(p => p.pid), [129, 130]);
    assert.deepEqual((await handle('list_processes', { name: 'PROCESS130' })).processes, [{ pid: 130, name: 'process130' }]);
    const { file, args, options } = calls[0];
    assert.equal(options.shell, false);
    assert.equal(options.timeout, platform === 'win32' ? 30000 : 10000);
    assert(options.maxBuffer > 0);
    assert.equal(options.env.LD_PRELOAD, undefined);
    if (platform === 'win32') {
      assert.match(file, /\\System32\\WindowsPowerShell\\v1.0\\powershell.exe$/i);
      assert.match(args.at(-1), /\$_\.Id,\$_\.ProcessName/);
      assert.doesNotMatch(args.at(-1), /CommandLine|Environment|Path/);
    } else {
      assert.equal(file, platform === 'linux' ? '/usr/bin/ps' : '/bin/ps');
      assert.deepEqual(args, ['-A', '-o', 'pid=', '-o', platform === 'linux' ? 'comm=' : 'ucomm=']);
    }
  }
});

test('Linux limits service operations to concrete units in the current local user manager', async () => {
  const { calls, handle } = fixture('linux', 'LoadState=loaded\nActiveState=active\n');
  assert.deepEqual(await handle('service_status', { name: 'demo' }), { name: 'demo', state: 'active' });
  for (const action of ['start', 'stop']) {
    assert.deepEqual(await handle(action + '_service', { name: 'demo' }), { name: 'demo', action, requested: true });
    const { file, args, options } = calls.at(-1);
    assert.equal(file, '/usr/bin/systemctl');
    assert.deepEqual(args, ['--user', '--no-pager', '--no-ask-password', action, '--', 'demo.service']);
    assert.equal(options.env.DBUS_SESSION_BUS_ADDRESS, 'unix:path=/run/user/501/bus');
  }
  const missing = fixture('linux', 'LoadState=not-found\nActiveState=inactive\n');
  assert.equal((await missing.handle('service_status', { name: 'demo' })).state, 'not-found');
});

test('macOS uses the current GUI domain, keeps launchd environment private and requests a graceful stop', async () => {
  const { calls, handle } = fixture('darwin', 'gui/501/demo = {\n\tstate = running\n\tenvironment = { SECRET = not-for-report }\n}');
  assert.deepEqual(await handle('service_status', { name: 'demo' }), { name: 'demo', state: 'running' });
  await handle('start_service', { name: 'demo' });
  await handle('stop_service', { name: 'demo' });
  assert.deepEqual(calls.map(c => c.args), [['print', 'gui/501/demo'], ['kickstart', 'gui/501/demo'], ['kill', 'SIGTERM', 'gui/501/demo']]);
  assert(calls.every(c => c.file === '/bin/launchctl'));
});

test('Windows SCM mutations pass the registered name as an argument; status uses a constant query', async () => {
  const { calls, handle } = fixture('win32', 'Running\r\n', ['sample-agent']);
  assert.equal((await handle('service_status', { name: 'sample-agent' })).state, 'running');
  assert.equal(calls[0].options.env.LOOMWARD_SERVICE_NAME, 'sample-agent');
  assert.equal(calls[0].options.timeout, 30000);
  assert(!calls[0].args.at(-1).includes('sample-agent'));
  for (const action of ['start', 'stop']) {
    await handle(action + '_service', { name: 'sample-agent' });
    const call = calls.at(-1);
    assert.match(call.file, /^[A-Z]:\\Windows\\System32\\sc\.exe$/i);
    assert.deepEqual(call.args, [action, 'sample-agent']);
    assert.equal(call.options.shell, false);
    assert.equal(call.options.timeout, 10000);
  }
});

test('cancellation is propagated and helper output never becomes an RPC error', async () => {
  let called = false;
  const handle = createNativeServiceHandler({ platform: 'linux', uid: 501, services: ['demo'], runner: async (file, args, options) => {
    called = true;
    assert(!options.signal?.aborted);
    throw new Error('PRIVATE HELPER STDERR');
  } });
  await assert.rejects(handle('stop_service', { name: 'demo' }, { signal: AbortSignal.abort() }), { name: 'AbortError' });
  assert.equal(called, false);
  await assert.rejects(handle('stop_service', { name: 'demo' }), error => !String(error).includes('PRIVATE'));
  const oversized = fixture('linux', 'x'.repeat(1024 * 1024));
  await assert.rejects(oversized.handle('list_processes'), /could not be confirmed/);

  const kernelNames = fixture('linux', ' 42 kworker/u16:2\n 101 /usr/bin/node\n');
  const kRes = await kernelNames.handle('list_processes', {});
  assert.deepEqual(kRes.processes, [{ pid: 42, name: 'kworker/u16:2' }, { pid: 101, name: 'node' }]);
});
