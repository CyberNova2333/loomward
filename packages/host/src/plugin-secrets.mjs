// SPDX-License-Identifier: AGPL-3.0-only
// This file is part of LoomWard (织盾) and is licensed under GNU AGPLv3 with Additional Terms (see LICENSE and LICENSE-ADDITIONAL_TERMS-zh-CN.md; ref: LICENSE-ADDITIONAL_TERMS-en.md).
// Namespaced extension secret store isolating each extension's API keys outside workspaces and strictly separate from host owner credentials.
// Stores secret payloads in OS keyring backends (DPAPI / Keychain / Secret Service) with headless posix-file fallback and automatic legacy migration.
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  MAX_PLUGIN_SECRET_KEYS,
  PLUGIN_SECRET_BINDER,
  PLUGIN_UNIT_ID_RE,
  assertValidPluginNamespace,
  assertValidPluginSecretKey,
  assertValidPluginSecretValue,
} from '@loomward/shared';
import { assertConfigOutsideWorkspace } from '../../../local/capabilities.mjs';
import { assertPrivateFile, assertPrivateState } from '../../../local/host-safety.mjs';

const MAX_PLUGIN_SECRET_FILE_BYTES = 256 * 1024;
const MAX_KEYRING_BUFFER_BYTES = 512 * 1024;
const PLUGIN_SECRETS_DIR = 'plugin-secrets';
const INDEX_FILE = 'index.json';
const KEYRING_ID_RE = /^[A-Za-z0-9._-]{1,128}$/;
const BACKEND_TYPES = new Set([
  'macos-keychain',
  'linux-secret-service',
  'windows-dpapi',
  'posix-file',
]);

function normalizeRequestedBackend(requested = 'auto') {
  if (typeof requested !== 'string' || !requested.trim()) return 'auto';
  const trimmed = requested.trim().toLowerCase();
  if (trimmed === 'keychain') return 'macos-keychain';
  if (trimmed === 'secret-service') return 'linux-secret-service';
  if (trimmed === 'dpapi') return 'windows-dpapi';
  if (trimmed === 'file') return 'posix-file';
  return trimmed;
}

function keychainExecutable() {
  return '/usr/bin/security';
}

function secretToolExecutable() {
  for (const candidate of ['/usr/bin/secret-tool', '/bin/secret-tool']) {
    if (fs.existsSync(candidate)) return candidate;
  }
  return null;
}

function defaultMacosKeychainProbe() {
  if (!fs.existsSync(keychainExecutable())) return false;
  try {
    execFileSync(keychainExecutable(), ['default-keychain'], { timeout: 5000, stdio: ['ignore', 'pipe', 'pipe'] });
    execFileSync(keychainExecutable(), ['show-keychain-info'], { timeout: 5000, stdio: ['ignore', 'pipe', 'pipe'] });
    return true;
  } catch {
    return false;
  }
}

function defaultLinuxSecretServiceProbe() {
  const bin = secretToolExecutable();
  if (!bin || !process.env.DBUS_SESSION_BUS_ADDRESS) return false;
  try {
    execFileSync(bin, ['search', 'service', 'cbnv.loomward.plugin-secrets.probe'], {
      timeout: 5000,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    return true;
  } catch (error) {
    return error?.status === 0 || (error?.status === 1 && !String(error?.stderr || '').trim());
  }
}

function windowsPowerShellEnv() {
  const systemRoot = process.env.SystemRoot || 'C:\\Windows';
  if (!path.isAbsolute(systemRoot) || systemRoot.startsWith('\\\\')) {
    throw new Error('Cannot locate the Windows system shell.');
  }
  const system32 = path.join(systemRoot, 'System32');
  const shellHome = path.join(system32, 'WindowsPowerShell', 'v1.0');
  return {
    executable: path.join(shellHome, 'powershell.exe'),
    cwd: shellHome,
    env: {
      SystemRoot: systemRoot,
      WINDIR: systemRoot,
      USERPROFILE: os.homedir(),
      PATH: system32,
      PSModulePath: path.join(shellHome, 'Modules'),
    },
  };
}

function assertSecretsDir(dir, requirePrivateState) {
  if (requirePrivateState) {
    assertPrivateState(dir);
    return;
  }
  const st = fs.lstatSync(dir);
  if (st.isSymbolicLink() || !st.isDirectory()) {
    throw new Error('Plugin secrets directory must be an ordinary non-linked directory.');
  }
}

function readBoundedPrivateJsonSync(filePath, { requirePrivateState = true } = {}) {
  const dir = path.dirname(filePath);
  if (fs.existsSync(dir)) {
    assertSecretsDir(dir, requirePrivateState);
  }
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0) | (fs.constants.O_NONBLOCK || 0);
  let fd;
  try {
    fd = fs.openSync(filePath, flags);
  } catch (error) {
    if (error?.code === 'ENOENT') return null;
    throw error;
  }
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile() || stat.nlink !== 1 || stat.size > MAX_PLUGIN_SECRET_FILE_BYTES) {
      throw new Error('Plugin secrets file must be a regular single-link file within size limit.');
    }
    if (requirePrivateState) {
      if (process.platform === 'win32') {
        assertPrivateFile(filePath);
      } else {
        if (typeof process.getuid === 'function' && stat.uid !== process.getuid()) {
          throw new Error('Plugin secrets file has an untrusted owner.');
        }
        if ((stat.mode & 0o077) !== 0) {
          throw new Error('Plugin secrets file permissions must restrict access to the owner (0600).');
        }
      }
    }
    const raw = fs.readFileSync(fd, 'utf8');
    if (!raw.trim()) return null;
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('Corrupt plugin secrets file format.');
    }
    return parsed;
  } finally {
    try { fs.closeSync(fd); } catch {}
  }
}

function atomicWritePrivateJsonSync(targetPath, data, { workspaceRoots = [], requirePrivateState = true } = {}) {
  assertConfigOutsideWorkspace(targetPath, workspaceRoots);
  const dir = path.dirname(targetPath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  assertSecretsDir(dir, requirePrivateState);
  if (requirePrivateState && process.platform !== 'win32') {
    fs.chmodSync(dir, 0o700);
  }
  const tmpPath = path.join(dir, `.tmp-plugin-secret-${crypto.randomUUID()}.json`);
  const flags = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | (fs.constants.O_NOFOLLOW || 0);
  let fd;
  try {
    fd = fs.openSync(tmpPath, flags, 0o600);
    fs.writeFileSync(fd, JSON.stringify(data, null, 2), 'utf8');
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = undefined;
    if (process.platform !== 'win32') fs.chmodSync(tmpPath, 0o600);
    fs.renameSync(tmpPath, targetPath);
  } catch (error) {
    if (fd !== undefined) {
      try { fs.closeSync(fd); } catch {}
    }
    try { fs.rmSync(tmpPath, { force: true }); } catch {}
    throw error;
  }
}

function sanitizeSecretRecord(unitId, rawRecord) {
  if (!rawRecord || typeof rawRecord !== 'object' || Array.isArray(rawRecord)) {
    return { version: 1, unitId, updatedAt: null, secrets: {} };
  }
  const safeSecrets = {};
  for (const [k, v] of Object.entries(rawRecord.secrets || {})) {
    try {
      assertValidPluginSecretKey(k);
      assertValidPluginSecretValue(v);
      safeSecrets[k] = v;
    } catch {}
  }
  return {
    version: 1,
    unitId,
    updatedAt: typeof rawRecord.updatedAt === 'string' ? rawRecord.updatedAt : null,
    secrets: safeSecrets,
  };
}

function pluginServiceName(resolvedState) {
  let canonicalDir = resolvedState;
  try {
    canonicalDir = fs.realpathSync(resolvedState);
  } catch {}
  const hash = crypto.createHash('sha256').update(canonicalDir).digest('hex').slice(0, 16);
  return `cbnv.loomward.plugin-secrets.${hash}`;
}

function isBackendSupportedOnPlatform(backend, platform) {
  if (backend === 'posix-file') return true;
  if (backend === 'windows-dpapi') return platform === 'win32';
  if (backend === 'macos-keychain') return platform === 'darwin';
  if (backend === 'linux-secret-service') return platform === 'linux';
  return false;
}

export function resolvePluginSecretBackend({
  requested = 'auto',
  stateDir = null,
  requirePrivateState = true,
  platform = process.platform,
  probes = null,
} = {}) {
  if (!stateDir) return 'memory';
  const normalized = normalizeRequestedBackend(requested);
  if (normalized !== 'auto') {
    if (!BACKEND_TYPES.has(normalized)) {
      throw new Error(`Unsupported plugin secret backend: ${String(requested)}`);
    }
    if (normalized === 'windows-dpapi' && platform !== 'win32') {
      throw new Error('windows-dpapi plugin secret backend requires Windows.');
    }
    if (normalized === 'macos-keychain' && platform !== 'darwin') {
      throw new Error('macos-keychain plugin secret backend requires macOS.');
    }
    if (normalized === 'linux-secret-service' && platform !== 'linux') {
      throw new Error('linux-secret-service plugin secret backend requires Linux.');
    }
    if (normalized === 'windows-dpapi' && !requirePrivateState) {
      throw new Error('windows-dpapi plugin secret backend requires private state directory ACLs.');
    }
    return normalized;
  }

  if (!requirePrivateState) return 'posix-file';

  const resolvedState = path.resolve(stateDir);
  const indexPath = path.join(resolvedState, PLUGIN_SECRETS_DIR, INDEX_FILE);
  try {
    const existingIndex = readBoundedPrivateJsonSync(indexPath, { requirePrivateState });
    if (
      existingIndex
      && BACKEND_TYPES.has(existingIndex.backend)
      && isBackendSupportedOnPlatform(existingIndex.backend, platform)
    ) {
      return existingIndex.backend;
    }
  } catch {}

  const secretsMetaPath = path.join(resolvedState, 'secrets.meta.json');
  try {
    const ownerMeta = readBoundedPrivateJsonSync(secretsMetaPath, { requirePrivateState });
    if (ownerMeta?.backend === 'posix-file') {
      return 'posix-file';
    }
  } catch {}

  if (platform === 'win32') return 'windows-dpapi';

  if (platform === 'darwin') {
    const canKeychain = typeof probes?.canUseMacosKeychain === 'function'
      ? probes.canUseMacosKeychain()
      : defaultMacosKeychainProbe();
    if (canKeychain) return 'macos-keychain';
    throw new Error('macOS login Keychain is unavailable or locked. Unlock Keychain or configure pluginSecretsBackend: "posix-file".');
  }

  if (platform === 'linux') {
    const canSecretService = typeof probes?.canUseLinuxSecretService === 'function'
      ? probes.canUseLinuxSecretService()
      : defaultLinuxSecretServiceProbe();
    return canSecretService ? 'linux-secret-service' : 'posix-file';
  }

  return 'posix-file';
}

function recordsMatchExactly(expected, actual) {
  if (!actual || typeof actual !== 'object' || Array.isArray(actual)) return false;
  const expSecrets = expected.secrets || {};
  const actSecrets = actual.secrets || {};
  const expKeys = Object.keys(expSecrets).sort();
  const actKeys = Object.keys(actSecrets).sort();
  if (expKeys.length !== actKeys.length) return false;
  return expKeys.every((k, idx) => k === actKeys[idx] && expSecrets[k] === actSecrets[k]);
}

function assertKeyringIds(service, unitId) {
  if (!KEYRING_ID_RE.test(service || '') || !KEYRING_ID_RE.test(unitId || '')) {
    throw new Error('Invalid plugin keyring identifier.');
  }
}

function createOsKeyringAdapter({ backend, resolvedState, service }) {
  if (backend === 'macos-keychain') {
    const secBin = keychainExecutable();
    const read = unitId => {
      assertKeyringIds(service, unitId);
      let raw;
      try {
        raw = execFileSync(secBin, ['find-generic-password', '-s', service, '-a', unitId, '-w'], {
          encoding: 'utf8',
          timeout: 15000,
          maxBuffer: MAX_KEYRING_BUFFER_BYTES,
          stdio: ['ignore', 'pipe', 'pipe'],
        }).trim();
      } catch (error) {
        if (error?.status === 44) return null;
        const stderrText = String(error?.stderr || '').toLowerCase();
        if (stderrText.includes('could not be found')) return null;
        throw new Error('Plugin Keychain read failed. Verify macOS Keychain is unlocked.');
      }
      if (!raw) return null;
      try {
        return JSON.parse(Buffer.from(raw, 'base64').toString('utf8'));
      } catch {
        throw new Error('Plugin Keychain payload is invalid or corrupted.');
      }
    };
    const write = (unitId, record) => {
      assertKeyringIds(service, unitId);
      const encoded = Buffer.from(JSON.stringify(record), 'utf8').toString('base64');
      try {
        execFileSync(secBin, ['-i'], {
          input: `add-generic-password -U -s "${service}" -a "${unitId}" -w "${encoded}"\n`,
          encoding: 'utf8',
          timeout: 15000,
          maxBuffer: MAX_KEYRING_BUFFER_BYTES,
          stdio: ['pipe', 'pipe', 'pipe'],
        });
      } catch {
        throw new Error('Plugin Keychain write failed. Verify macOS Keychain is unlocked.');
      }
      const verified = read(unitId);
      if (!recordsMatchExactly(record, verified)) {
        throw new Error('Plugin Keychain round-trip verification failed.');
      }
    };
    const del = unitId => {
      assertKeyringIds(service, unitId);
      try {
        execFileSync(secBin, ['-i'], {
          input: `delete-generic-password -s "${service}" -a "${unitId}"\n`,
          encoding: 'utf8',
          timeout: 15000,
          stdio: ['pipe', 'ignore', 'ignore'],
        });
      } catch {}
    };
    return { name: backend, read, write, delete: del };
  }

  if (backend === 'linux-secret-service') {
    const bin = secretToolExecutable();
    if (!bin) throw new Error('secret-tool is not installed.');
    const read = unitId => {
      assertKeyringIds(service, unitId);
      let raw;
      try {
        raw = execFileSync(bin, ['lookup', 'service', service, 'account', unitId], {
          encoding: 'utf8',
          timeout: 15000,
          maxBuffer: MAX_KEYRING_BUFFER_BYTES,
          stdio: ['ignore', 'pipe', 'pipe'],
        }).trim();
      } catch (error) {
        if (error?.status === 1 && !String(error?.stderr || '').trim()) return null;
        throw new Error('Plugin Secret Service lookup failed. Verify session keyring is unlocked.');
      }
      if (!raw) return null;
      try {
        return JSON.parse(Buffer.from(raw, 'base64').toString('utf8'));
      } catch {
        throw new Error('Plugin Secret Service payload is invalid or corrupted.');
      }
    };
    const write = (unitId, record) => {
      assertKeyringIds(service, unitId);
      const encoded = Buffer.from(JSON.stringify(record), 'utf8').toString('base64');
      try {
        execFileSync(bin, ['store', `--label=LoomWard Plugin Secrets (${unitId})`, 'service', service, 'account', unitId], {
          input: encoded,
          encoding: 'utf8',
          timeout: 15000,
          maxBuffer: MAX_KEYRING_BUFFER_BYTES,
          stdio: ['pipe', 'pipe', 'pipe'],
        });
      } catch {
        throw new Error('Plugin Secret Service store failed. Verify session keyring is unlocked.');
      }
      const verified = read(unitId);
      if (!recordsMatchExactly(record, verified)) {
        throw new Error('Plugin Secret Service round-trip verification failed.');
      }
    };
    const del = unitId => {
      assertKeyringIds(service, unitId);
      try {
        execFileSync(bin, ['clear', 'service', service, 'account', unitId], {
          timeout: 15000,
          stdio: ['ignore', 'ignore', 'ignore'],
        });
      } catch {}
    };
    return { name: backend, read, write, delete: del };
  }

  if (backend === 'windows-dpapi') {
    const script = path.resolve(import.meta.dirname, '../../../scripts/Secrets.ps1');
    const read = unitId => {
      assertValidPluginNamespace(unitId);
      const { executable, env, cwd } = windowsPowerShellEnv();
      let raw;
      try {
        raw = execFileSync(executable, [
          '-NoProfile',
          '-NonInteractive',
          '-ExecutionPolicy',
          'RemoteSigned',
          '-File',
          script,
          '-Action',
          'PluginGet',
          '-StateDir',
          resolvedState,
          '-UnitId',
          unitId,
        ], {
          env,
          cwd,
          windowsHide: true,
          encoding: 'utf8',
          maxBuffer: MAX_KEYRING_BUFFER_BYTES,
          timeout: 15000,
          stdio: ['ignore', 'pipe', 'pipe'],
        }).replace(/^\uFEFF/, '');
      } catch {
        throw new Error('Windows DPAPI plugin secret read failed.');
      }
      if (!raw || !raw.trim()) return null;
      try {
        return JSON.parse(raw);
      } catch {
        throw new Error('Windows DPAPI plugin secret payload is corrupted.');
      }
    };
    const write = (unitId, record) => {
      assertValidPluginNamespace(unitId);
      const { executable, env, cwd } = windowsPowerShellEnv();
      const jsonText = JSON.stringify(record);
      try {
        execFileSync(executable, [
          '-NoProfile',
          '-NonInteractive',
          '-ExecutionPolicy',
          'RemoteSigned',
          '-File',
          script,
          '-Action',
          'PluginSet',
          '-StateDir',
          resolvedState,
          '-UnitId',
          unitId,
        ], {
          input: jsonText,
          env,
          cwd,
          windowsHide: true,
          encoding: 'utf8',
          maxBuffer: 65536,
          timeout: 15000,
          stdio: ['pipe', 'pipe', 'pipe'],
        });
      } catch {
        throw new Error('Windows DPAPI plugin secret write failed.');
      }
      const verified = read(unitId);
      if (!recordsMatchExactly(record, verified)) {
        throw new Error('Windows DPAPI plugin secret round-trip verification failed.');
      }
    };
    const del = unitId => {
      assertValidPluginNamespace(unitId);
      const { executable, env, cwd } = windowsPowerShellEnv();
      try {
        execFileSync(executable, [
          '-NoProfile',
          '-NonInteractive',
          '-ExecutionPolicy',
          'RemoteSigned',
          '-File',
          script,
          '-Action',
          'PluginDelete',
          '-StateDir',
          resolvedState,
          '-UnitId',
          unitId,
        ], {
          env,
          cwd,
          windowsHide: true,
          encoding: 'utf8',
          maxBuffer: 65536,
          timeout: 15000,
          stdio: ['ignore', 'ignore', 'ignore'],
        });
      } catch {
        throw new Error('Windows DPAPI plugin secret deletion failed.');
      }
    };
    return { name: backend, read, write, delete: del };
  }

  throw new Error(`Unsupported keyring backend: ${String(backend)}`);
}

export function createPluginSecretsStore({
  stateDir = null,
  workspaceRoots = [],
  requirePrivateState = true,
  backend = 'auto',
  backendAdapter = null,
  onSecretsChanged = () => {},
} = {}) {
  const memoryStore = new Map();
  const scopedCache = new Map();
  const resolvedState = stateDir ? path.resolve(stateDir) : null;
  const secretsRoot = resolvedState ? path.join(resolvedState, PLUGIN_SECRETS_DIR) : null;
  const serviceId = resolvedState ? pluginServiceName(resolvedState) : null;
  let resolvedInfo = null;

  function ensureBackendResolved() {
    if (resolvedInfo) return resolvedInfo;
    if (backendAdapter) {
      const adapterName = typeof backendAdapter.name === 'string' && backendAdapter.name.trim()
        ? backendAdapter.name.trim()
        : 'custom-keyring';
      resolvedInfo = {
        backend: resolvedState ? adapterName : 'memory',
        service: serviceId,
        isKeyring: Boolean(resolvedState && adapterName !== 'posix-file' && adapterName !== 'memory'),
        adapter: backendAdapter,
      };
      return resolvedInfo;
    }
    const chosen = resolvePluginSecretBackend({
      requested: backend,
      stateDir: resolvedState,
      requirePrivateState,
    });
    const isKeyring = chosen !== 'memory' && chosen !== 'posix-file';
    resolvedInfo = {
      backend: chosen,
      service: isKeyring ? serviceId : null,
      isKeyring,
      adapter: isKeyring ? createOsKeyringAdapter({ backend: chosen, resolvedState, service: serviceId }) : null,
    };
    return resolvedInfo;
  }

  function filePathForUnit(unitId) {
    assertValidPluginNamespace(unitId);
    if (!secretsRoot) return null;
    const p = path.join(secretsRoot, `${unitId}.secrets.json`);
    assertConfigOutsideWorkspace(p, workspaceRoots);
    return p;
  }

  function indexFilePath() {
    if (!secretsRoot) return null;
    const p = path.join(secretsRoot, INDEX_FILE);
    assertConfigOutsideWorkspace(p, workspaceRoots);
    return p;
  }

  function readIndex(info) {
    const idxPath = indexFilePath();
    if (!idxPath) return { version: 1, backend: info.backend, service: info.service, units: {} };
    const raw = readBoundedPrivateJsonSync(idxPath, { requirePrivateState });
    if (!raw) return { version: 1, backend: info.backend, service: info.service, units: {} };
    const cleanUnits = {};
    if (raw.units && typeof raw.units === 'object' && !Array.isArray(raw.units)) {
      for (const [uid, entry] of Object.entries(raw.units)) {
        if (!PLUGIN_UNIT_ID_RE.test(uid) || !entry || typeof entry !== 'object' || Array.isArray(entry)) continue;
        const keys = Array.isArray(entry.keys)
          ? [...new Set(entry.keys.filter(k => typeof k === 'string'))].filter(k => {
              try {
                assertValidPluginSecretKey(k);
                return true;
              } catch {
                return false;
              }
            }).sort()
          : [];
        cleanUnits[uid] = {
          keys,
          updatedAt: typeof entry.updatedAt === 'string' ? entry.updatedAt : null,
        };
      }
    }
    return {
      version: 1,
      backend: info.backend,
      service: info.service,
      units: cleanUnits,
    };
  }

  function writeIndex(info, indexDoc) {
    const idxPath = indexFilePath();
    if (!idxPath) return;
    atomicWritePrivateJsonSync(idxPath, {
      version: 1,
      backend: info.backend,
      ...(info.service ? { service: info.service } : {}),
      units: indexDoc.units,
    }, { workspaceRoots, requirePrivateState });
  }

  function upsertIndexUnit(info, unitId, record) {
    const indexDoc = readIndex(info);
    indexDoc.units[unitId] = {
      keys: Object.keys(record.secrets).sort(),
      updatedAt: record.updatedAt,
    };
    writeIndex(info, indexDoc);
  }

  function migrateLegacyUnitFileIfPresent(unitId, info) {
    const legacyPath = filePathForUnit(unitId);
    if (!legacyPath) return null;
    const st = fs.lstatSync(legacyPath, { throwIfNoEntry: false });
    if (!st) return null;
    const legacyRaw = readBoundedPrivateJsonSync(legacyPath, { requirePrivateState });
    const legacyRecord = sanitizeSecretRecord(unitId, legacyRaw);

    let existingKeyring = null;
    try {
      existingKeyring = info.adapter.read(unitId);
    } catch {
      throw new Error('Failed to migrate legacy plugin secrets: keyring read error.');
    }

    let authoritative = legacyRecord;
    if (existingKeyring) {
      authoritative = sanitizeSecretRecord(unitId, existingKeyring);
    } else if (Object.keys(legacyRecord.secrets).length > 0) {
      try {
        info.adapter.write(unitId, legacyRecord);
        const verifyRead = sanitizeSecretRecord(unitId, info.adapter.read(unitId));
        if (!recordsMatchExactly(legacyRecord, verifyRead)) {
          throw new Error('Migration verification mismatch.');
        }
      } catch {
        throw new Error('Failed to migrate legacy plugin secrets to keyring backend.');
      }
    }

    upsertIndexUnit(info, unitId, authoritative);
    fs.rmSync(legacyPath, { force: true });
    return authoritative;
  }

  function loadUnitRecord(unitId) {
    assertValidPluginNamespace(unitId);
    const info = ensureBackendResolved();
    if (info.backend === 'memory') {
      return memoryStore.get(unitId) ?? { version: 1, unitId, updatedAt: null, secrets: {} };
    }
    if (!info.isKeyring) {
      const filePath = filePathForUnit(unitId);
      const existing = readBoundedPrivateJsonSync(filePath, { requirePrivateState });
      return sanitizeSecretRecord(unitId, existing);
    }

    const migrated = migrateLegacyUnitFileIfPresent(unitId, info);
    if (migrated) return migrated;

    let fromKeyring;
    try {
      fromKeyring = info.adapter.read(unitId);
    } catch {
      throw new Error('Failed to read plugin secrets from keyring backend.');
    }
    if (!fromKeyring) {
      return { version: 1, unitId, updatedAt: null, secrets: {} };
    }
    return sanitizeSecretRecord(unitId, fromKeyring);
  }

  function saveUnitRecord(unitId, record) {
    const info = ensureBackendResolved();
    if (info.backend === 'memory') {
      memoryStore.set(unitId, record);
      return;
    }
    if (!info.isKeyring) {
      const filePath = filePathForUnit(unitId);
      atomicWritePrivateJsonSync(filePath, record, { workspaceRoots, requirePrivateState });
      return;
    }
    if (Object.keys(record.secrets).length === 0) {
      try {
        info.adapter.delete(unitId);
      } catch {
        throw new Error('Failed to delete empty plugin secret entry from keyring backend.');
      }
    } else {
      try {
        info.adapter.write(unitId, record);
      } catch {
        throw new Error('Failed to save plugin secrets to keyring backend.');
      }
    }
    upsertIndexUnit(info, unitId, record);
    const legacyPath = filePathForUnit(unitId);
    if (legacyPath && fs.lstatSync(legacyPath, { throwIfNoEntry: false })) {
      fs.rmSync(legacyPath, { force: true });
    }
  }

  function metaForRecord(record) {
    return Object.freeze({
      unitId: record.unitId,
      keys: Object.freeze(Object.keys(record.secrets).sort()),
      updatedAt: record.updatedAt,
    });
  }

  function notifyChanged(unitId) {
    try {
      onSecretsChanged(unitId);
    } catch {}
  }

  const adminView = Object.freeze({
    getBackendInfo() {
      const info = ensureBackendResolved();
      return Object.freeze({
        backend: info.backend,
        service: info.service,
        encryptedAtRest: info.isKeyring,
      });
    },

    listUnitsMeta() {
      const info = ensureBackendResolved();
      const units = [];
      if (info.backend === 'memory') {
        for (const [unitId, rec] of memoryStore.entries()) {
          if (PLUGIN_UNIT_ID_RE.test(unitId)) units.push(metaForRecord(rec));
        }
        return Object.freeze(units.sort((a, b) => a.unitId.localeCompare(b.unitId)));
      }
      if (!fs.existsSync(secretsRoot)) return Object.freeze([]);
      assertSecretsDir(secretsRoot, requirePrivateState);

      if (!info.isKeyring) {
        for (const entry of fs.readdirSync(secretsRoot, { withFileTypes: true })) {
          if (!entry.isFile() || !entry.name.endsWith('.secrets.json')) continue;
          const unitId = entry.name.slice(0, -'.secrets.json'.length);
          if (!PLUGIN_UNIT_ID_RE.test(unitId)) continue;
          try {
            units.push(metaForRecord(loadUnitRecord(unitId)));
          } catch {}
        }
        return Object.freeze(units.sort((a, b) => a.unitId.localeCompare(b.unitId)));
      }

      for (const entry of fs.readdirSync(secretsRoot, { withFileTypes: true })) {
        if (!entry.isFile() || !entry.name.endsWith('.secrets.json')) continue;
        const unitId = entry.name.slice(0, -'.secrets.json'.length);
        if (!PLUGIN_UNIT_ID_RE.test(unitId)) continue;
        try {
          migrateLegacyUnitFileIfPresent(unitId, info);
        } catch {}
      }

      const indexDoc = readIndex(info);
      for (const [unitId, meta] of Object.entries(indexDoc.units)) {
        units.push(Object.freeze({
          unitId,
          keys: Object.freeze([...meta.keys]),
          updatedAt: meta.updatedAt ?? null,
        }));
      }
      return Object.freeze(units.sort((a, b) => a.unitId.localeCompare(b.unitId)));
    },

    getUnitSecretMeta(unitId) {
      return metaForRecord(loadUnitRecord(unitId));
    },

    setSecrets(unitId, entries, { replace = false } = {}) {
      assertValidPluginNamespace(unitId);
      if (!entries || typeof entries !== 'object' || Array.isArray(entries)) {
        throw new TypeError('Secret entries must be a plain key-value object.');
      }
      const rec = loadUnitRecord(unitId);
      const nextSecrets = replace ? {} : { ...rec.secrets };
      for (const [rawKey, rawVal] of Object.entries(entries)) {
        const key = assertValidPluginSecretKey(rawKey);
        if (rawVal === null || rawVal === '') {
          delete nextSecrets[key];
          continue;
        }
        nextSecrets[key] = assertValidPluginSecretValue(rawVal);
      }
      if (Object.keys(nextSecrets).length > MAX_PLUGIN_SECRET_KEYS) {
        throw new RangeError(`Extension unit ${unitId} cannot store more than ${MAX_PLUGIN_SECRET_KEYS} secret keys.`);
      }
      const nextRecord = {
        version: 1,
        unitId,
        updatedAt: new Date().toISOString(),
        secrets: nextSecrets,
      };
      saveUnitRecord(unitId, nextRecord);
      notifyChanged(unitId);
      return metaForRecord(nextRecord);
    },

    deleteSecret(unitId, key) {
      assertValidPluginNamespace(unitId);
      const cleanKey = assertValidPluginSecretKey(key);
      const rec = loadUnitRecord(unitId);
      const nextSecrets = { ...rec.secrets };
      const existed = Object.hasOwn(nextSecrets, cleanKey);
      delete nextSecrets[cleanKey];
      const nextRecord = {
        version: 1,
        unitId,
        updatedAt: new Date().toISOString(),
        secrets: nextSecrets,
      };
      saveUnitRecord(unitId, nextRecord);
      notifyChanged(unitId);
      return Object.freeze({
        deleted: existed,
        meta: metaForRecord(nextRecord),
      });
    },
  });

  function bindUnit(unitId) {
    const cleanUnit = assertValidPluginNamespace(unitId);
    if (scopedCache.has(cleanUnit)) return scopedCache.get(cleanUnit);
    const facade = Object.freeze({
      describeKeys() {
        return metaForRecord(loadUnitRecord(cleanUnit)).keys;
      },
      hasSecret(key) {
        const cleanKey = assertValidPluginSecretKey(key);
        const rec = loadUnitRecord(cleanUnit);
        return Object.hasOwn(rec.secrets, cleanKey);
      },
      getSecret(key) {
        const cleanKey = assertValidPluginSecretKey(key);
        const rec = loadUnitRecord(cleanUnit);
        return Object.hasOwn(rec.secrets, cleanKey) ? rec.secrets[cleanKey] : null;
      },
      buildChildEnvBindings(mapping) {
        if (!mapping || typeof mapping !== 'object' || Array.isArray(mapping)) {
          throw new TypeError('buildChildEnvBindings expects an { ENV_VAR: SECRET_KEY } map.');
        }
        const rec = loadUnitRecord(cleanUnit);
        const env = Object.create(null);
        for (const [envName, secretKey] of Object.entries(mapping)) {
          if (typeof envName !== 'string' || !SECRET_KEY_RE_COMPAT.test(envName)) {
            throw new TypeError(`Invalid target env variable name: ${String(envName)}`);
          }
          const cleanKey = assertValidPluginSecretKey(secretKey);
          if (Object.hasOwn(rec.secrets, cleanKey)) {
            env[envName] = rec.secrets[cleanKey];
          }
        }
        return { ...env };
      },
    });
    scopedCache.set(cleanUnit, facade);
    return facade;
  }

  const binderService = Object.freeze({
    [PLUGIN_SECRET_BINDER]: bindUnit,
  });

  return Object.freeze({
    adminView,
    binderService,
  });
}

const SECRET_KEY_RE_COMPAT = /^[A-Z][A-Z0-9_]{1,63}$/;
