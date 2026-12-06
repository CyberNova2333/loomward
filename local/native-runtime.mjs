// SPDX-License-Identifier: AGPL-3.0-only
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { TOOL_DEFINITIONS, createToolRuntime } from './tools.mjs';
import { beneath } from './file-safety.mjs';
import { createWindowsReplacementGuard } from './windows-acl.mjs';
import { filterToolsByCapabilities, isToolEnabled, readCapabilitiesSync } from './capabilities.mjs';
import { digest } from './request-policy.mjs';
import { createNativeServiceHandler, nativeServiceTools, normalizeNativeServices } from './native-services.mjs';

const fileTools = TOOL_DEFINITIONS.filter(tool => !['exec_command', 'command_status', 'stop_command'].includes(tool.name));
export function buildNativeTools(services = []) {
  return [...structuredClone(fileTools), ...nativeServiceTools(services)];
}

export async function createNativeRuntime(config) {
  if (config.executionMode !== 'native' || config.sandbox?.enabled !== false || config.requireLocalApproval !== true) {
    throw new Error('Native operation requires an explicit native installation with local approval.');
  }
  if (!Array.isArray(config.roots) || !config.roots.length || config.roots.length > 32) {
    throw new Error('Native operation requires between 1 and 32 approved directories.');
  }
  const sensitiveDirs = (process.platform === 'win32'
    ? [
        process.env.SystemRoot || 'C:\\Windows',
        'C:\\Program Files',
        path.join(os.homedir(), '.ssh'),
        path.join(os.homedir(), '.gnupg'),
        path.join(os.homedir(), '.aws'),
      ]
    : [
        '/etc',
        '/proc',
        '/sys',
        '/dev',
        '/boot',
        path.join(os.homedir(), '.ssh'),
        path.join(os.homedir(), '.gnupg'),
        path.join(os.homedir(), '.aws'),
      ]);
  const resolvedSensitive = await Promise.all(sensitiveDirs.map(dir => fs.realpath(dir).catch(() => path.resolve(dir))));
  const roots = await Promise.all(config.roots.map(async root => {
    if (typeof root !== 'string' || !path.isAbsolute(root)) throw new Error('Invalid native workspace root.');
    const resolved = await fs.realpath(root);
    if (path.resolve(root) !== resolved || beneath(os.homedir(), resolved) || resolved === path.parse(resolved).root) {
      throw new Error('Invalid native workspace root.');
    }
    if (resolvedSensitive.some(dir => beneath(resolved, dir) || beneath(dir, resolved))) {
      throw new Error('Sensitive system or credential directories cannot be mounted as native roots.');
    }
    return resolved;
  }));
  const services = normalizeNativeServices(config.nativeServices ?? []);
  const definitions = buildNativeTools(services);
  const serviceNames = new Set(nativeServiceTools(services).map(tool => tool.name));
  const actions = createNativeServiceHandler({ services });
  const guards = new Map();
  if (process.platform === 'win32') {
    for (const root of roots) guards.set(root, await createWindowsReplacementGuard(root));
  }
  const files = await createToolRuntime({
    ...config, roots, allowExec: false, executionMode: 'native',
    protectedPaths: [path.resolve(import.meta.dirname, '..'), ...(config.nodeRoot ? [config.nodeRoot] : [])],
    async beforeReplace(file, root) {
      const guard = guards.get(root);
      if (guard) await guard('/workspace/' + path.relative(root, file).split(path.sep).join('/'));
    },
  });
  const defaultCwd = await fs.realpath(config.defaultCwd || roots[0]);
  const approvalContext = Object.freeze({ mode: 'native', defaultCwd,
    policyDigest: digest({ roots, rootIdentities: files.rootIdentities, services, defaultCwd }) });
  let closed = false;
  const shutdown = new AbortController();
  return {
    approvalContext,
    async handleRpc(body, options = {}) {
      const id = body?.id ?? null;
      const error = (code, message) => ({ jsonrpc: '2.0', id, error: { code, message } });
      const reply = result => ({ jsonrpc: '2.0', id, result });
      if (closed) return error(-32603, 'Native runtime is stopping.');
      if (body?.method !== 'tools/list' && body?.method !== 'tools/call') return files.handleRpc(body, options);
      const opts = { configAllowExec: config.allowExec === true, workspaceRoots: roots };
      const policy = readCapabilitiesSync(config.stateDir, opts);
      if (body.method === 'tools/list') return reply({ tools: filterToolsByCapabilities(definitions, policy, opts) });
      const name = body.params?.name;
      if (!definitions.some(tool => tool.name === name)) return error(-32602, 'Tool is unavailable in native mode.');
      const verdict = isToolEnabled(name, policy, opts);
      if (!verdict.enabled) return error(-32001, verdict.reason);
      if (!serviceNames.has(name)) return files.handleRpc(body, options);
      try {
        const signal = options.signal ? AbortSignal.any([options.signal, shutdown.signal]) : shutdown.signal;
        signal.throwIfAborted();
        const value = await actions(name, body.params.arguments ?? {}, { signal });
        await files.audit(name, true);
        return reply({ content: [{ type: 'text', text: JSON.stringify(value) }], structuredContent: value });
      } catch {
        await files.audit(name, false);
        return reply({ isError: true, content: [{ type: 'text', text: 'Native process or service operation failed. Verify the registered name, account permissions and current service state.' }] });
      }
    },
    async close() { closed = true; shutdown.abort(); await files.close(); },
  };
}
