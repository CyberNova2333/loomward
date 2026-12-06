import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import childProcess, { execFile } from 'node:child_process';
import { syncBuiltinESMExports } from 'node:module';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { loadSecrets, proxyCandidates } from '../local/connector.mjs';

const exec = promisify(execFile);
const windows = process.platform === 'win32';
const systemRoot = process.env.SystemRoot || 'C:\\Windows';
const shellHome = path.join(systemRoot, 'System32', 'WindowsPowerShell', 'v1.0');
const shell = path.join(shellHome, 'powershell.exe');
const secretScript = fileURLToPath(new URL('../scripts/Secrets.ps1', import.meta.url));
const safetyScript = fileURLToPath(new URL('../scripts/State-Safety.ps1', import.meta.url));
const quoted = value => `'${value.replaceAll("'", "''")}'`;
const safeEnv = { SystemRoot: systemRoot, WINDIR: systemRoot, USERPROFILE: os.homedir(),
  PATH: path.join(systemRoot, 'System32'), PSModulePath: path.join(shellHome, 'Modules') };
const ps = (code, env = safeEnv) => exec(shell, ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'RemoteSigned', '-Command', code], {
  env, cwd: shellHome, windowsHide: true, timeout: 20000, maxBuffer: 65536,
});

async function fixture(t) {
  const base = await fs.mkdtemp(path.join(os.homedir(), '.agentdock-secret-test-'));
  t.after(async () => {
    assert.equal(path.dirname(base), os.homedir());
    assert.ok(path.basename(base).startsWith('.agentdock-secret-test-'));
    await fs.rm(base, { recursive: true, force: true });
  });
  await ps(`$ErrorActionPreference='Stop'; . ${quoted(safetyScript)};
    $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User;
    $acl=[Security.AccessControl.DirectorySecurity]::new();
    $acl.SetAccessRuleProtection($true,$false); $acl.SetOwner($sid);
    foreach($principal in @($sid,[Security.Principal.SecurityIdentifier]::new('S-1-5-18'))){
      $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($principal,'FullControl','ContainerInherit,ObjectInherit','None','Allow'));
    }
    [IO.Directory]::SetAccessControl(${quoted(base)},$acl);`);
  const state = path.join(base, 'state');
  await fs.mkdir(state);
  // Synthetic values only; this fixture never reads the installed state directory.
  const expected = { bridgeToken: 'disposable-bridge-canary', ownerPassword: 'disposable-password-canary', ownerPasswordHash: 'disposable-hash-canary' };
  const payload = Buffer.from(JSON.stringify(expected), 'utf8').toString('base64');
  await ps(`$ErrorActionPreference='Stop'; . ${quoted(safetyScript)};
    Add-Type -AssemblyName System.Security;
    $plain=[Convert]::FromBase64String(${quoted(payload)});
    $entropy=[Text.Encoding]::UTF8.GetBytes('cbnv.agentdock-bridge.secrets.v1');
    try {
      $cipher=[Security.Cryptography.ProtectedData]::Protect($plain,$entropy,[Security.Cryptography.DataProtectionScope]::CurrentUser);
      [IO.File]::WriteAllText(${quoted(path.join(state, 'secrets.dpapi'))},[Convert]::ToBase64String($cipher));
    } finally {[Array]::Clear($plain,0,$plain.Length)}`);
  const moduleRoot = path.join(base, 'modules');
  // These discoverable manifests contain no executable module. Any attempt to load
  // one fails because its declared fixture assembly does not exist.
  for (const [module, command] of [['Microsoft.PowerShell.Utility', 'Add-Type'], ['Microsoft.PowerShell.Management', 'Get-ItemProperty']]) {
    const directory = path.join(moduleRoot, module);
    await fs.mkdir(directory, { recursive: true });
    await fs.writeFile(path.join(directory, `${module}.psd1`),
      `@{ ModuleVersion='99.0.0'; RequiredAssemblies=@('unavailable-fixture.dll'); CmdletsToExport=@('${command}') }`);
  }
  const poisonedEnv = { ...process.env, PSModulePath: `${moduleRoot};${safeEnv.PSModulePath}` };
  return { base, state, expected, poisonedEnv };
}

test('credential subprocess and proxy discovery ignore inherited module paths', { skip: !windows, timeout: 80000 }, async t => {
  const { state, expected, poisonedEnv } = await fixture(t);
  // Confirm the fixture is discoverable without importing it into the control shell.
  const { stdout } = await ps("Get-Module -ListAvailable -Name Microsoft.PowerShell.Utility | ForEach-Object { $_.Version.ToString() }", poisonedEnv);
  assert.ok(stdout.trim().split(/\s+/).includes('99.0.0'));
  const launches = [];
  const nativeExec = childProcess.execFileSync;
  const observer = t.mock.method(childProcess, 'execFileSync', (file, args, options) => {
    launches.push({ file, cwd: options.cwd, modulePath: options.env?.PSModulePath, script: args.includes('-File') });
    return nativeExec(file, args, options);
  });
  syncBuiltinESMExports();
  const previous = process.env.PSModulePath;
  process.env.PSModulePath = poisonedEnv.PSModulePath;
  try {
    assert.deepEqual(loadSecrets(state), expected);
    assert.ok(Array.isArray(proxyCandidates()));
  } finally {
    observer.mock.restore();
    syncBuiltinESMExports();
    if (previous === undefined) delete process.env.PSModulePath;
    else process.env.PSModulePath = previous;
  }
  assert.deepEqual(launches, [true, false].map(script => ({
    file: shell, cwd: shellHome, modulePath: safeEnv.PSModulePath, script,
  })));
});

test('direct credential export binds system modules before loading DPAPI data', { skip: !windows, timeout: 80000 }, async t => {
  const { state, expected, poisonedEnv } = await fixture(t);
  const { stdout, stderr } = await exec(shell, ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'RemoteSigned', '-File', secretScript,
    '-Action', 'Export', '-StateDir', state], { env: poisonedEnv, windowsHide: true, timeout: 20000, maxBuffer: 65536 });
  assert.equal(stderr, '');
  assert.deepEqual(JSON.parse(stdout), expected);
});

test('credential failures expose neither captured shell streams nor raw parse errors', { skip: !windows, timeout: 60000 }, async t => {
  const { state } = await fixture(t);
  await fs.writeFile(path.join(state, 'secrets.dpapi'), 'synthetic-invalid-DPAPI');
  assert.throws(() => loadSecrets(state), error => {
    assert.equal(error.message, 'Protected credential loading failed. Check the trusted local installation.');
    for (const field of ['stdout', 'stderr', 'output', 'cause', 'cmd']) assert.equal(field in error, false);
    return true;
  });
});

test('credential creation protects the destination and refuses a linked state path', { skip: !windows, timeout: 80000 }, async t => {
  const { base, poisonedEnv } = await fixture(t);
  const state = path.join(base, 'new-state');
  const runCreate = directory => exec(shell, ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'RemoteSigned', '-File', secretScript,
    '-Action', 'Create', '-StateDir', directory], { env: poisonedEnv, windowsHide: true, timeout: 20000, maxBuffer: 65536 });
  const created = await runCreate(state);
  assert.equal(created.stderr, '');
  assert.ok((await fs.stat(path.join(state, 'secrets.dpapi'))).size > 0);
  await ps(`$ErrorActionPreference='Stop'; . ${quoted(safetyScript)}; $null=Assert-PrivateState ${quoted(state)}`);
  const target = path.join(base, 'empty-target'), link = path.join(base, 'linked-state');
  await fs.mkdir(target);
  const permission = async () => (await ps(`$ErrorActionPreference='Stop'; . ${quoted(safetyScript)}; (Get-Acl -LiteralPath ${quoted(target)}).Sddl`)).stdout.trim();
  const beforePermission = await permission();
  await fs.symlink(target, link, 'junction');
  try { await assert.rejects(runCreate(link), /symbolic links|junctions/); }
  finally { await fs.unlink(link); }
  assert.deepEqual(await fs.readdir(target), []);
  assert.equal(await permission(), beforePermission, 'Rejected linked paths must preserve target permissions');
});

test('Windows DPAPI plugin-secrets stores encrypted records separately from owner secrets.dpapi and migrates legacy files', { skip: !windows, timeout: 80000 }, async t => {
  const { state } = await fixture(t);
  const { PLUGIN_SECRET_BINDER } = await import('@loomward/shared');
  const { createPluginSecretsStore } = await import('../packages/host/src/plugin-secrets.mjs');

  const pluginDir = path.join(state, 'plugin-secrets');
  await fs.mkdir(pluginDir, { recursive: true });
  const legacyFile = path.join(pluginDir, 'dpapi-unit.secrets.json');
  await fs.writeFile(legacyFile, JSON.stringify({
    version: 1,
    unitId: 'dpapi-unit',
    updatedAt: '2026-12-01T00:00:00.000Z',
    secrets: { MODEL_KEY: 'win-dpapi-canary-987654' },
  }));

  const store = createPluginSecretsStore({ stateDir: state });
  assert.equal(store.adminView.getBackendInfo().backend, 'windows-dpapi');
  const units = store.adminView.listUnitsMeta();
  assert.equal(units.length, 1);
  assert.deepEqual(units[0].keys, ['MODEL_KEY']);
  await assert.rejects(fs.access(legacyFile), { code: 'ENOENT' });

  const dpapiFile = path.join(pluginDir, 'dpapi-unit.secrets.dpapi');
  const cipherText = await fs.readFile(dpapiFile, 'utf8');
  assert.equal(cipherText.includes('win-dpapi-canary-987654'), false);
  assert.equal(store.binderService[PLUGIN_SECRET_BINDER]('dpapi-unit').getSecret('MODEL_KEY'), 'win-dpapi-canary-987654');

  assert.equal(store.adminView.deleteSecret('dpapi-unit', 'MODEL_KEY').deleted, true);
  await assert.rejects(fs.access(dpapiFile), { code: 'ENOENT' });
});
