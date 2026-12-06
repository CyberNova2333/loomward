// SPDX-License-Identifier: AGPL-3.0-only
import assert from 'node:assert/strict';
import test from 'node:test';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { createToolRuntime } from '../local/tools.mjs';

async function setup(t, beforeReplace) {
  const base = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'lw-native-file-')));
  t.after(() => fs.rm(base, { recursive: true, force: true }));
  const root = path.join(base, 'plugins'), inner = path.join(root, 'example');
  await fs.mkdir(inner, { recursive: true });
  const file = path.join(inner, 'settings.ini'), state = path.join(base, 'state');
  await fs.mkdir(state);
  await fs.writeFile(file, 'version=1\n', { mode: 0o640 });
  const runtime = await createToolRuntime({ executionMode: 'native', roots: [root, inner], stateDir: state, beforeReplace });
  t.after(() => runtime.close());
  const call = (name, args) => runtime.handleRpc({ jsonrpc: '2.0', method: 'tools/call', id: 1, params: { name, arguments: { path: file, ...args } } });
  return { file, inner, call };
}

test('a native replacement checks exactly the owning registered directory', async t => {
  const calls = [];
  const { file, inner, call } = await setup(t, (file, root) => calls.push({ file, root }));
  const before = await fs.stat(file);
  const result = await call('edit_file', { old_text: 'version=1', new_text: 'version=2' });
  assert.notEqual(result.result?.isError, true, result.result?.content[0].text);
  assert.deepEqual(calls, [{ file, root: inner }]);
  const after = await fs.stat(file);
  assert.deepEqual([after.uid, after.gid, after.mode], [before.uid, before.gid, before.mode]);
  assert.equal(await fs.readFile(file, 'utf8'), 'version=2\n');
});

test('native replacements leave files with extended attributes untouched', { skip: !['linux', 'darwin'].includes(process.platform) }, async t => {
  const { file, inner, call } = await setup(t);
  const linux = process.platform === 'linux';
  const attribute = linux ? 'user.loomward-test' : 'org.loomward.test';
  if (linux) execFileSync('/usr/bin/python3', ['-I', '-S', '-c', 'import os,sys; os.setxattr(sys.argv[1], sys.argv[2], b"fixture")', file, attribute]);
  else execFileSync('/usr/bin/xattr', ['-w', attribute, 'fixture', file]);
  const before = await fs.stat(file, { bigint: true });
  for (const [name, args] of [['edit_file', { old_text: '1', new_text: '2' }], ['write_file', { overwrite: true, content: 'next' }]]) {
    const response = await call(name, args);
    assert.equal(response.result.isError, true);
    assert.match(response.result.content[0].text, /permissions or extended attributes/);
  }
  assert.equal((await fs.stat(file, { bigint: true })).ino, before.ino);
  assert.equal(await fs.readFile(file, 'utf8'), 'version=1\n');
  assert.deepEqual(await fs.readdir(inner), ['settings.ini']);
  const attributeValue = linux
    ? execFileSync('/usr/bin/python3', ['-I', '-S', '-c', 'import os,sys; print(os.getxattr(sys.argv[1], sys.argv[2]).decode())', file, attribute])
    : execFileSync('/usr/bin/xattr', ['-p', attribute, file]);
  assert.equal(attributeValue.toString().trim(), 'fixture');
});

test('native replacement refuses a custom POSIX or macOS ACL', { skip: !['linux', 'darwin'].includes(process.platform) }, async t => {
  const { file, call } = await setup(t);
  if (process.platform === 'darwin') execFileSync('/bin/chmod', ['+a', 'everyone allow read', file]);
  else {
    try { execFileSync('/usr/bin/setfacl', ['-m', 'u:10001:r', file]); }
    catch (error) { if (error.code === 'ENOENT') return t.skip('setfacl is unavailable'); throw error; }
  }
  const before = await fs.stat(file, { bigint: true });
  const response = await call('write_file', { overwrite: true, content: 'replacement' });
  assert.match(response.result.content[0].text, /permissions or extended attributes/);
  assert.equal((await fs.stat(file, { bigint: true })).ino, before.ino);
  assert.equal(await fs.readFile(file, 'utf8'), 'version=1\n');
});

test('native delete_file rejects POSIX extended attributes and invokes beforeReplace on ordinary files', { skip: !['linux', 'darwin'].includes(process.platform) }, async t => {
  const { file, call } = await setup(t);
  const linux = process.platform === 'linux';
  const attribute = linux ? 'user.loomward-test' : 'org.loomward.test';
  if (linux) execFileSync('/usr/bin/python3', ['-I', '-S', '-c', 'import os,sys; os.setxattr(sys.argv[1], sys.argv[2], b"fixture")', file, attribute]);
  else execFileSync('/usr/bin/xattr', ['-w', attribute, 'fixture', file]);
  const blocked = await call('delete_file', {});
  assert.equal(blocked.result.isError, true);
  assert.match(blocked.result.content[0].text, /permissions or extended attributes/);
  assert.equal(await fs.readFile(file, 'utf8'), 'version=1\n');

  const cleanCalls = [];
  const cleanSetup = await setup(t, (f, root) => cleanCalls.push({ f, root }));
  const deleted = await cleanSetup.call('delete_file', {});
  assert.notEqual(deleted.result?.isError, true);
  assert.deepEqual(cleanCalls, [{ f: cleanSetup.file, root: cleanSetup.inner }]);
  await assert.rejects(fs.stat(cleanSetup.file), { code: 'ENOENT' });
});
