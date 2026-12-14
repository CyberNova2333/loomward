// SPDX-License-Identifier: AGPL-3.0-only
// This file is part of AgentDock Bridge and is licensed under GNU AGPLv3 with Additional Terms (see LICENSE and LICENSE-ADDITIONAL_TERMS-zh-CN.md; ref: LICENSE-ADDITIONAL_TERMS-en.md).
import fs from 'node:fs/promises';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { assertPrivateFile, assertPrivateState, protectedExecutionMode } from './host-safety.mjs';
import { verifyInstalledReleaseSync } from './release-integrity.mjs';
import os from 'node:os';
import { execFileSync } from 'node:child_process';
import { exportSecretsSync } from './host-secrets.mjs';

export const defaultStateDirectory = () => path.join(os.homedir(), '.agentdock-bridge');
function windowsPowerShell() {
  const systemRoot = process.env.SystemRoot || 'C:\\Windows';
  if (!path.isAbsolute(systemRoot) || systemRoot.startsWith('\\\\')) throw new Error('Cannot locate the Windows system shell.');
  const system32 = path.join(systemRoot, 'System32');
  const shellHome = path.join(system32, 'WindowsPowerShell', 'v1.0');
  // Module imports and CLR startup must not inherit project/toolchain overrides.
  // Use the OS directory as cwd as well, rather than a caller-controlled project.
  return {
    executable: path.join(shellHome, 'powershell.exe'), cwd: shellHome,
    env: { SystemRoot: systemRoot, WINDIR: systemRoot, USERPROFILE: os.homedir(),
      PATH: system32, PSModulePath: path.join(shellHome, 'Modules') },
  };
}

export function loadSecrets(stateDir, { fields } = {}) {
  if (process.platform !== 'win32') return exportSecretsSync(stateDir, { fields });
  const script = path.resolve(import.meta.dirname, '..', 'scripts', 'Secrets.ps1');
  try {
    const { executable, env, cwd } = windowsPowerShell();
    const json = execFileSync(executable, ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'RemoteSigned', '-File', script,
      '-Action', 'Export', '-StateDir', stateDir], { env, cwd, windowsHide: true, encoding: 'utf8', maxBuffer: 65536, timeout: 15000,
      stdio: ['ignore', 'pipe', 'pipe'] });
    const data = JSON.parse(json.replace(/^\uFEFF/, ''));
    if (Array.isArray(fields) && fields.length) {
      const subset = {};
      for (const field of fields) subset[field] = data[field];
      return subset;
    }
    return data;
  } catch (error) {
    // Never attach the child error, command, or captured credential streams.
    const failure = new Error('Protected credential loading failed. Check the trusted local installation.');
    if (error.code === 'ETIMEDOUT') failure.code = 'CREDENTIAL_EXPORT_TIMEOUT';
    throw failure;
  }
}

let cachedOsProxies = { key: '', expiresAt: 0, values: [] };

function normalizeProxyCandidate(raw) {
  if (!raw || typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const withScheme = /^https?:\/\//i.test(trimmed) ? trimmed : `http://${trimmed}`;
  try {
    const parsed = new URL(withScheme);
    if (!['http:', 'https:'].includes(parsed.protocol) || !parsed.hostname) return null;
    if (parsed.pathname === '/' && !parsed.search && !parsed.hash && !trimmed.endsWith('/')) return parsed.origin;
    return parsed.toString();
  } catch {
    return null;
  }
}

function bypassesNoProxy(targetOrigin) {
  if (!targetOrigin) return false;
  let hostname, port;
  try {
    const parsed = new URL(targetOrigin);
    hostname = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
    port = parsed.port || (parsed.protocol === 'https:' ? '443' : '80');
  } catch { return false; }
  const rules = (process.env.NO_PROXY || process.env.no_proxy || '')
    .split(',')
    .map(item => item.trim().toLowerCase())
    .filter(Boolean);
  for (const rule of rules) {
    if (rule === '*') return true;
    const [ruleHostPart, rulePort] = rule.startsWith('[')
      ? [rule.slice(1, rule.indexOf(']')), rule.slice(rule.indexOf(']') + 2)]
      : rule.split(':');
    if (rulePort && rulePort !== port) continue;
    const cleanRule = ruleHostPart.replace(/^\.+/, '');
    if (!cleanRule) continue;
    if (hostname === cleanRule || hostname.endsWith(`.${cleanRule}`)) return true;
  }
  return false;
}

function osProxyCandidates() {
  const now = Date.now();
  const key = `${process.platform}:${process.arch}`;
  if (cachedOsProxies.key === key && now < cachedOsProxies.expiresAt) return cachedOsProxies.values;
  const values = [];
  if (process.platform === 'win32') {
    try {
      const script = String.raw`$p=Get-ItemProperty -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction Stop; if($p.ProxyEnable -eq 1){[Console]::Write("$($p.ProxyServer)|$($p.ProxyOverride)")}`;
      const { executable, env, cwd } = windowsPowerShell();
      const raw = execFileSync(executable, ['-NoProfile', '-NonInteractive', '-Command', script], { env, cwd, encoding: 'utf8', windowsHide: true, timeout: 5000, stdio: ['ignore', 'pipe', 'pipe'] }).trim();
      const [value = ''] = raw.split('|');
      const server = value.includes('=') ? value.match(/(?:^|;)https=([^;]+)/)?.[1] || value.match(/(?:^|;)http=([^;]+)/)?.[1] : value;
      const normalized = normalizeProxyCandidate(server);
      if (normalized) values.push(normalized);
    } catch { /* Direct and environment routes remain usable. */ }
  } else if (process.platform === 'darwin') {
    try {
      const output = execFileSync('/usr/sbin/scutil', ['--proxy'], { encoding: 'utf8', timeout: 3000, stdio: ['ignore', 'pipe', 'ignore'] });
      const pick = (enableKey, hostKey, portKey) => {
        if (!new RegExp(`\\b${enableKey}\\s*:\\s*1\\b`).test(output)) return null;
        const host = output.match(new RegExp(`\\b${hostKey}\\s*:\\s*(\\S+)`))?.[1];
        const port = output.match(new RegExp(`\\b${portKey}\\s*:\\s*(\\d+)`))?.[1];
        if (!host || !port) return null;
        const formattedHost = host.includes(':') && !host.startsWith('[') ? `[${host}]` : host;
        return normalizeProxyCandidate(`http://${formattedHost}:${port}`);
      };
      const server = pick('HTTPSEnable', 'HTTPSProxy', 'HTTPSPort') || pick('HTTPEnable', 'HTTPProxy', 'HTTPPort');
      if (server) values.push(server);
    } catch { /* Direct and environment routes remain usable. */ }
  }
  cachedOsProxies = { key, expiresAt: now + 30000, values };
  return values;
}

export function proxyCandidates(targetOrigin) {
  if (bypassesNoProxy(targetOrigin)) return [null];
  const options = [null];
  for (const value of [process.env.HTTPS_PROXY, process.env.https_proxy, process.env.HTTP_PROXY, process.env.http_proxy]) {
    const normalized = normalizeProxyCandidate(value);
    if (normalized) options.push(normalized);
  }
  for (const candidate of osProxyCandidates()) options.push(candidate);
  return [...new Set(options)].sort((a, b) => Number(Boolean(b)) - Number(Boolean(a)));
}

class ConnectorReporter {
  constructor(stateDir, origin) {
    this.stateDir = stateDir;
    this.origin = origin;
    this.logQueue = Promise.resolve();
    this.statusQueue = Promise.resolve();
    this.lastOnline = null;
    this.lastStatusAt = 0;
  }

  record(event, fields = {}) {
    if (!this.stateDir) return Promise.resolve();
    const action = this.logQueue.then(async () => {
      try {
        const log = path.join(this.stateDir, 'connector.log');
        const info = await fs.stat(log).catch(() => null);
        if (info?.size > 1024 * 1024) {
          await fs.unlink(`${log}.1`).catch(() => {});
          await fs.rename(log, `${log}.1`).catch(() => {});
        }
        await fs.appendFile(log, JSON.stringify({ time: new Date().toISOString(), event, ...fields }) + '\n', { mode: 0o600 });
      } catch { /* Logging must not expose transport failures or interrupt tools. */ }
    });
    this.logQueue = action.catch(() => {});
    return action;
  }

  status(online, { force = false } = {}) {
    if (!this.stateDir) return Promise.resolve();
    const now = Date.now();
    if (!force && this.lastOnline === online && now - this.lastStatusAt < 60000) return Promise.resolve();
    this.lastOnline = online;
    this.lastStatusAt = now;
    const action = this.statusQueue.then(async () => {
      const target = path.join(this.stateDir, 'connector-status.json');
      const temp = path.join(this.stateDir, `.status-${process.pid}-${Math.random().toString(16).slice(2)}.tmp`);
      try {
        const payload = JSON.stringify({
          pid: process.pid, online, updatedAt: new Date().toISOString(), origin: this.origin,
          ...(this.getKernelSummary && { kernel: this.getKernelSummary() }),
        }, null, 2);
        const handle = await fs.open(temp, 'wx', 0o600);
        try { await handle.writeFile(payload, 'utf8'); await handle.sync(); } finally { await handle.close(); }
        await fs.rename(temp, target);
      } catch {
        await fs.rm(temp, { force: true }).catch(() => {});
      }
    });
    this.statusQueue = action.catch(() => {});
    return action;
  }

}

async function main() {
  const stateDir = path.resolve(process.argv[2] || defaultStateDirectory());
  let reporter;
  let stopPoll;
  try {
    assertPrivateState(stateDir);
    const configFile = assertPrivateFile(path.join(stateDir, 'config.json'));
    const config = JSON.parse(await fs.readFile(configFile, 'utf8'));
    reporter = new ConnectorReporter(stateDir, config.origin);
    const executionMode = protectedExecutionMode(config);
    if (!executionMode) {
      throw new Error('Protected startup requires an installed execution mode and local approval.');
    }
    delete process.env.AGENTDOCK_BRIDGE_TOKEN;
    const bundledRoot = path.resolve(import.meta.dirname, '..');
    const release = path.resolve(config.sourceRoot || bundledRoot);
    if (executionMode === 'native' || release !== bundledRoot) {
      // The checkout's foreground entry follows the same private release as the installed launchers.
      if (path.dirname(release) !== stateDir || !/^runtime-\d{8}-\d{6}-[a-f0-9]{8}$/.test(path.basename(release))) {
        throw new Error('Invalid active release directory.');
      }
      assertPrivateState(release);
    }
    if (path.dirname(release) === stateDir && /^runtime-\d{8}-\d{6}-[a-f0-9]{8}$/.test(path.basename(release))) {
      verifyInstalledReleaseSync(release, { stateDir });
    }
    let rpmDoc = null;
    try {
      rpmDoc = JSON.parse(await fs.readFile(path.join(release, 'rpm.json'), 'utf8'));
    } catch {
      rpmDoc = null;
    }
    const effectiveProfile = config.profile ?? rpmDoc?.profile ?? null;
    const activeRootIds = Array.isArray(rpmDoc?.rootPlugins)
      ? new Set(rpmDoc.rootPlugins.map(entry => entry?.id).filter(Boolean))
      : new Set(
          effectiveProfile === 'local-core'
            ? ['host']
            : effectiveProfile === 'desktop'
              ? ['host', 'sandbox', 'console']
              : ['host', 'sandbox', 'cloud-relay', 'console'],
        );
    const hasCloudRelay = activeRootIds.has('cloud-relay');
    const hasSandbox = activeRootIds.has('sandbox');
    let secrets = null;
    let relay = null;
    if (hasCloudRelay) {
      secrets = loadSecrets(stateDir, { fields: ['bridgeToken'] });
      relay = { origin: config.origin, bridgeToken: secrets.bridgeToken };
    }
    const { startLoomWardDaemon } = await import(pathToFileURL(path.join(release, 'packages/host/src/daemon.mjs')).href);
    const port = Number.isSafeInteger(config.webuiPort) ? config.webuiPort : 18797;
    const daemon = await startLoomWardDaemon({
      rootDir: release,
      requireFrozenRpm: true,
      ...(effectiveProfile ? { profile: effectiveProfile } : {}),
      origin: config.origin,
      stateDir,
      workspaceRoots: config.roots,
      ...(hasSandbox ? {
        sandboxConfig: { ...config, stateDir, auditFile: path.join(stateDir, 'audit.jsonl') },
        allowExec: config.allowExec === true,
        allowOutbound: config.sandbox?.allowOutbound === true,
      } : {}),
      ...(relay ? { relay } : {}),
      mcpHubBlockedOrigins: ['localhost', '127.0.0.1', '[::1]'].map(host => `http://${host}:${port}`),
      record: (event, fields) => reporter.record(event, fields),
      status: (online, options) => reporter.status(online, options),
    });
    reporter.getKernelSummary = daemon.getKernelSummary;
    await reporter.status(reporter.lastOnline === true, { force: true });
    if (secrets) secrets.bridgeToken = undefined;
    const reportTimer = setInterval(() => { void reporter.status(reporter.lastOnline === true); }, 60000);
    reportTimer.unref();
    let stopping = false;
    const shutdown = async (exitCode = 0) => {
      if (stopping) return;
      stopping = true;
      clearInterval(reportTimer);
      clearInterval(stopPoll);
      await daemon.stop();
      await reporter.status(false, { force: true });
      await Promise.all([reporter.logQueue, reporter.statusQueue]);
      process.exit(exitCode);
    };
    process.on('SIGINT', () => void shutdown(0));
    process.on('SIGTERM', () => void shutdown(0));
    process.on('uncaughtException', async () => { await reporter.record('uncaught_exception'); await shutdown(1); });
    process.on('unhandledRejection', async () => { await reporter.record('unhandled_rejection'); await shutdown(1); });
    // The local manager requests a clean stop without terminating unrelated processes.
    stopPoll = setInterval(async () => {
      if (await fs.access(path.join(stateDir, 'stop.request')).then(() => true, () => false)) {
        await shutdown(0);
      }
    }, 1000);
  } catch (error) {
    clearInterval(stopPoll);
    if (reporter) await reporter.record('startup_failed', { code: /^[A-Z0-9_]{1,48}$/.test(error?.code || '') ? error.code : 'STARTUP_ERROR' });
    else {
      try {
        await fs.appendFile(path.join(stateDir, 'connector.log'), JSON.stringify({
          time: new Date().toISOString(),
          event: 'startup_failed',
          code: /^[A-Z0-9_]{1,48}$/.test(error?.code || '') ? error.code : 'STARTUP_ERROR',
        }) + '\n', { mode: 0o600 });
      } catch {}
    }
    throw error;
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(import.meta.filename)) main().catch(() => {
  console.error('Connector startup failed. Check the local installation and protected configuration.');
  process.exitCode = 1;
});
