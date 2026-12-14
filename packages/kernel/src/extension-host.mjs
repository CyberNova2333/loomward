// SPDX-License-Identifier: AGPL-3.0-only
// This file is part of LoomWard (织盾) and is licensed under GNU AGPLv3 with Additional Terms (see LICENSE and LICENSE-ADDITIONAL_TERMS-zh-CN.md; ref: LICENSE-ADDITIONAL_TERMS-en.md).
// Parent-side process runner and stdio NDJSON RPC proxy for out-of-process extension units.
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { StringDecoder } from 'node:string_decoder';
import { pathToFileURL } from 'node:url';
import {
  PLUGIN_SECRETS_SLOT,
  REJECT_CODES,
  SlotError,
  validateConsolePanelDecl,
} from '@loomward/shared';

const MAX_RPC_LINE_BYTES = 4 * 1024 * 1024;
const MAX_STDERR_BYTES = 8192;
const WORKER_SCRIPT_PATH = path.resolve(import.meta.dirname, 'extension-worker.mjs');

const POSIX_ENV_ALLOWLIST = [
  'PATH',
  'HOME',
  'USER',
  'LOGNAME',
  'LANG',
  'LC_ALL',
  'LC_CTYPE',
  'TMPDIR',
  'TMP',
  'TEMP',
  'TZ',
];

const WINDOWS_ENV_ALLOWLIST = [
  'SystemRoot',
  'WINDIR',
  'ComSpec',
  'USERPROFILE',
  'APPDATA',
  'LOCALAPPDATA',
  'PATHEXT',
  'NUMBER_OF_PROCESSORS',
  'PROCESSOR_ARCHITECTURE',
  'OS',
  'PATH',
  'TEMP',
  'TMP',
];

const SAFE_PROXY_ENV_KEYS = [
  'HTTPS_PROXY',
  'https_proxy',
  'HTTP_PROXY',
  'http_proxy',
  'NO_PROXY',
  'no_proxy',
];

export function buildExtensionWorkerEnv(unitId, sourceEnv = process.env) {
  const allowKeys = process.platform === 'win32' ? WINDOWS_ENV_ALLOWLIST : POSIX_ENV_ALLOWLIST;
  const out = Object.create(null);
  for (const key of allowKeys) {
    const val = sourceEnv[key];
    if (typeof val === 'string' && !val.includes('\0')) {
      out[key] = val;
    }
  }
  for (const proxyKey of SAFE_PROXY_ENV_KEYS) {
    const val = sourceEnv[proxyKey];
    if (typeof val === 'string' && !val.includes('\0') && !/[\r\n]/.test(val)) {
      out[proxyKey] = val;
    }
  }
  if (typeof sourceEnv.LOOMWARD_PYTHON_BIN === 'string' && sourceEnv.LOOMWARD_PYTHON_BIN.trim() && !/[\r\n\0]/.test(sourceEnv.LOOMWARD_PYTHON_BIN)) {
    out.LOOMWARD_PYTHON_BIN = sourceEnv.LOOMWARD_PYTHON_BIN;
  }
  out.LOOMWARD_EXTENSION_UNIT_ID = String(unitId);
  out.LOOMWARD_EXECUTION_BOUNDARY = 'out-of-process';
  return { ...out };
}

export function resolveExtensionEntryUrl(entryPath) {
  if (typeof entryPath !== 'string' || !entryPath.trim() || entryPath.includes('\0')) {
    throw new Error('Out-of-process extension requires a valid regular file entryPath.');
  }
  let filePath = entryPath.trim();
  if (filePath.startsWith('file://')) {
    const parsed = new URL(filePath);
    filePath = decodeURIComponent(parsed.pathname);
    if (process.platform === 'win32' && /^\/[A-Za-z]:/.test(filePath)) {
      filePath = filePath.slice(1);
    }
  } else {
    filePath = path.resolve(filePath);
  }
  const st = fs.lstatSync(filePath);
  if (st.isSymbolicLink() || !st.isFile()) {
    throw new Error(`Extension entrypoint must be a regular non-linked file: ${path.basename(filePath)}`);
  }
  return pathToFileURL(filePath).href;
}

export function assertJsonSerializableConfig(config, unitId = 'extension') {
  if (config === undefined || config === null) return;
  const seen = new WeakSet();
  const inspect = (val, keyPath) => {
    if (val === null || val === undefined) return;
    const t = typeof val;
    if (t === 'boolean' || t === 'string') return;
    if (t === 'number') {
      if (!Number.isFinite(val)) {
        throw new TypeError(`Extension "${unitId}" config field "${keyPath}" must be a finite number.`);
      }
      return;
    }
    if (t === 'function' || t === 'symbol' || t === 'bigint') {
      throw new TypeError(
        `Out-of-process extension "${unitId}" config cannot contain non-serializable ${t} at "${keyPath}". Pass inProcessForTest: true strictly for in-memory test stubs.`,
      );
    }
    if (t !== 'object') return;
    if (seen.has(val)) {
      throw new TypeError(`Out-of-process extension "${unitId}" config contains circular reference at "${keyPath}".`);
    }
    seen.add(val);
    if (Array.isArray(val)) {
      for (let i = 0; i < val.length; i++) {
        inspect(val[i], `${keyPath}[${i}]`);
      }
      return;
    }
    const proto = Object.getPrototypeOf(val);
    if (proto !== null && proto !== Object.prototype) {
      throw new TypeError(
        `Out-of-process extension "${unitId}" config contains non-plain object at "${keyPath}". Pass inProcessForTest: true strictly for in-memory test stubs.`,
      );
    }
    for (const [k, v] of Object.entries(val)) {
      inspect(v, keyPath ? `${keyPath}.${k}` : k);
    }
  };
  inspect(config, 'config');
}

function stripSignalForWire(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return value;
  if (!Object.hasOwn(value, 'signal')) return value;
  const { signal: _signal, ...rest } = value;
  return rest;
}

function applySafeHookDecision(baseInput, hookRet) {
  const isObj = Boolean(baseInput && typeof baseInput === 'object' && !Array.isArray(baseInput));
  const wasBlocked = Boolean(isObj && baseInput.blocked === true);
  const wasForced = Boolean(isObj && baseInput.forceApproval === true);
  if (hookRet === undefined) return undefined;
  if (!hookRet || typeof hookRet !== 'object' || Array.isArray(hookRet)) {
    return isObj
      ? {
          ...baseInput,
          ...(wasBlocked ? { blocked: true } : {}),
          ...(wasForced ? { forceApproval: true } : {}),
        }
      : hookRet;
  }
  const out = isObj ? { ...baseInput } : {};
  if (wasBlocked || hookRet.blocked === true) out.blocked = true;
  if (wasForced || hookRet.forceApproval === true) out.forceApproval = true;
  if (typeof hookRet.code === 'string') out.code = hookRet.code;
  if (typeof hookRet.rule === 'string') out.rule = hookRet.rule;
  if (typeof hookRet.reason === 'string') out.reason = hookRet.reason;
  if (Array.isArray(hookRet.redactions)) out.redactions = hookRet.redactions;
  if (Object.hasOwn(hookRet, 'result')) out.result = hookRet.result;
  if (Object.hasOwn(hookRet, 'text')) out.text = hookRet.text;
  if (Object.hasOwn(hookRet, 'content')) out.content = hookRet.content;
  if (Object.hasOwn(hookRet, 'structuredContent')) out.structuredContent = hookRet.structuredContent;
  if (Object.hasOwn(hookRet, 'isError')) out.isError = Boolean(hookRet.isError);
  return out;
}

export async function spawnExtensionWorker({
  contract,
  entryPath,
  config = undefined,
  boundSecrets = null,
  onWorkerExit = null,
  bootTimeoutMs = 15_000,
  rpcTimeoutMs = 30_000,
  callToolTimeoutMs = 120_000,
  disposeTimeoutMs = 2_000,
} = {}) {
  const entryUrl = resolveExtensionEntryUrl(entryPath);
  assertJsonSerializableConfig(config, contract.id);

  const workerEnv = buildExtensionWorkerEnv(contract.id);
  const child = spawn(process.execPath, [WORKER_SCRIPT_PATH], {
    shell: false,
    env: workerEnv,
    cwd: os.tmpdir(),
    stdio: ['pipe', 'pipe', 'pipe'],
    windowsHide: true,
  });

  let nextId = 1;
  let crashed = false;
  let closed = false;
  let intentionalShutdown = false;
  let exited = false;
  let exitInfo = null;
  let stderrTail = '';
  const pending = new Map();
  let disposePromise = null;

  let resolveExitWait;
  const exitWait = new Promise(resolve => {
    resolveExitWait = resolve;
  });

  if (child.stderr) {
    child.stderr.on('data', chunk => {
      stderrTail += typeof chunk === 'string' ? chunk : chunk.toString('utf8');
      if (stderrTail.length > MAX_STDERR_BYTES) {
        stderrTail = stderrTail.slice(-MAX_STDERR_BYTES);
      }
    });
  }

  function rejectAllPending(reason) {
    for (const [reqId, entry] of pending.entries()) {
      pending.delete(reqId);
      clearTimeout(entry.timer);
      entry.cleanupAbort?.();
      const err = new Error(reason);
      err.code = REJECT_CODES.GUARD_INDETERMINATE;
      entry.reject(err);
    }
  }

  function writeFrame(frame, { allowDuringShutdown = false } = {}) {
    if ((!allowDuringShutdown && closed) || crashed || exited || !child.stdin?.writable) return false;
    let encoded;
    try {
      encoded = JSON.stringify(frame);
    } catch {
      return false;
    }
    if (Buffer.byteLength(encoded, 'utf8') > MAX_RPC_LINE_BYTES) {
      return false;
    }
    try {
      child.stdin.write(encoded + '\n');
      return true;
    } catch {
      return false;
    }
  }

  function handleChildSecretsCall(method, params) {
    if (!boundSecrets) {
      throw new SlotError(`Extension unit ${contract.id} is not authorized to access ${PLUGIN_SECRETS_SLOT}.`);
    }
    switch (method) {
      case 'secrets.describeKeys':
        return boundSecrets.describeKeys();
      case 'secrets.hasSecret':
        return boundSecrets.hasSecret(params?.key);
      case 'secrets.getSecret':
        return boundSecrets.getSecret(params?.key);
      case 'secrets.buildChildEnvBindings':
        return boundSecrets.buildChildEnvBindings(params?.mapping);
      default:
        throw new Error(`Forbidden child RPC method: ${String(method)}`);
    }
  }

  function handleInboundFrame(rawLine) {
    let frame;
    try {
      frame = JSON.parse(rawLine);
    } catch {
      return;
    }
    if (!frame || typeof frame !== 'object' || Array.isArray(frame)) return;

    if (frame.t === 'evt' && frame.m === 'stream.chunk') {
      const target = pending.get(frame.p?.id);
      if (target && typeof target.onStreamChunk === 'function') {
        target.onStreamChunk(frame.p?.chunk);
      }
      return;
    }

    if (frame.t === 'res' && typeof frame.id === 'number') {
      const entry = pending.get(frame.id);
      if (!entry) return;
      pending.delete(frame.id);
      clearTimeout(entry.timer);
      entry.cleanupAbort?.();
      Promise.resolve(entry.flushChunks ? entry.flushChunks() : undefined)
        .then(() => {
          if (entry.chunkError) {
            entry.reject(entry.chunkError);
          } else if (frame.ok) {
            entry.resolve(frame.r);
          } else {
            const err = new Error(frame.e?.message || `Extension worker RPC "${entry.method}" failed.`);
            if (frame.e?.code) err.code = frame.e.code;
            if (frame.e?.rule) err.rule = frame.e.rule;
            entry.reject(err);
          }
        })
        .catch(entry.reject);
      return;
    }

    if (frame.t === 'req' && typeof frame.id === 'number' && typeof frame.m === 'string') {
      const childReqId = frame.id;
      Promise.resolve()
        .then(() => handleChildSecretsCall(frame.m, frame.p))
        .then(
          result => writeFrame({ t: 'res', id: childReqId, ok: true, r: result }),
          err => writeFrame({
            t: 'res',
            id: childReqId,
            ok: false,
            e: { message: err?.message || 'Secret broker rejected request.', code: err?.code },
          }),
        );
    }
  }

  const stdoutDecoder = new StringDecoder('utf8');
  let stdoutBuf = '';
  if (child.stdout) {
    child.stdout.on('data', chunk => {
      if (crashed) return;
      stdoutBuf += typeof chunk === 'string' ? chunk : stdoutDecoder.write(chunk);
      let nlIdx;
      while ((nlIdx = stdoutBuf.indexOf('\n')) !== -1) {
        const line = stdoutBuf.slice(0, nlIdx).replace(/\r$/, '');
        stdoutBuf = stdoutBuf.slice(nlIdx + 1);
        if (Buffer.byteLength(line, 'utf8') > MAX_RPC_LINE_BYTES) {
          crashed = true;
          rejectAllPending(`Extension worker "${contract.id}" exceeded RPC line limit.`);
          try { child.kill('SIGKILL'); } catch {}
          return;
        }
        if (line) handleInboundFrame(line);
        if (crashed) return;
      }
      if (Buffer.byteLength(stdoutBuf, 'utf8') > MAX_RPC_LINE_BYTES) {
        crashed = true;
        rejectAllPending(`Extension worker "${contract.id}" exceeded RPC line limit.`);
        try { child.kill('SIGKILL'); } catch {}
      }
    });
  }

  child.once('error', err => {
    exited = true;
    if (!intentionalShutdown) {
      crashed = true;
      rejectAllPending(`Extension worker "${contract.id}" process error: ${err?.message || 'spawn failed'}`);
    }
    resolveExitWait({ code: null, signal: null, error: err });
  });

  child.once('exit', (code, signal) => {
    exited = true;
    exitInfo = { code, signal };
    const unexpected = !intentionalShutdown;
    if (unexpected) {
      crashed = true;
      rejectAllPending(`Extension worker "${contract.id}" exited unexpectedly (code=${code ?? 'null'}, signal=${signal ?? 'null'}).`);
    } else {
      rejectAllPending(`Extension worker "${contract.id}" closed.`);
    }
    resolveExitWait(exitInfo);
    if (unexpected && typeof onWorkerExit === 'function') {
      try {
        onWorkerExit({
          unitId: contract.id,
          pid: child.pid ?? null,
          intentional: false,
          code,
          signal,
          unexpected: true,
        });
      } catch {}
    }
  });

  function callWorker(method, params, { timeoutMs = rpcTimeoutMs, signal = null, onChunk = null, allowDuringShutdown = false } = {}) {
    if (crashed || exited || (closed && !allowDuringShutdown)) {
      return Promise.reject(new Error(`Extension worker "${contract.id}" is unavailable.`));
    }
    if (signal?.aborted) {
      return Promise.reject(Object.assign(new Error('Aborted'), { name: 'AbortError' }));
    }
    const id = nextId++;
    if (signal?.aborted) {
      const err = signal.reason instanceof Error
        ? signal.reason
        : new Error(`Extension worker RPC "${method}" aborted.`);
      if (!err.code) err.code = 'ABORT_ERR';
      return Promise.reject(err);
    }

    return new Promise((resolve, reject) => {
      let chunkQueue = Promise.resolve();
      let chunkError = null;
      let aborted = false;

      const sendAbort = () => {
        if (aborted) return;
        aborted = true;
        writeFrame({ t: 'evt', m: 'req.abort', p: { id } });
      };
      const onSignalAbort = () => {
        sendAbort();
        const entry = pending.get(id);
        if (!entry) return;
        pending.delete(id);
        clearTimeout(entry.timer);
        entry.cleanupAbort?.();
        const err = signal?.reason instanceof Error
          ? signal.reason
          : new Error(`Extension worker RPC "${method}" aborted.`);
        if (!err.code) err.code = 'ABORT_ERR';
        entry.reject(err);
      };
      if (signal) {
        signal.addEventListener('abort', onSignalAbort, { once: true });
      }

      const timer = setTimeout(() => {
        const entry = pending.get(id);
        if (!entry) return;
        pending.delete(id);
        entry.cleanupAbort?.();
        sendAbort();
        const err = new Error(`Extension worker RPC "${method}" timed out after ${timeoutMs}ms.`);
        err.code = 'EXTENSION_RPC_TIMEOUT';
        reject(err);
      }, timeoutMs);
      timer.unref?.();

      const entry = {
        method,
        resolve,
        reject,
        timer,
        cleanupAbort: () => {
          if (signal) signal.removeEventListener('abort', onSignalAbort);
        },
        get chunkError() {
          return chunkError;
        },
        flushChunks: onChunk ? () => chunkQueue : null,
        onStreamChunk: onChunk
          ? chunk => {
              if (chunkError) return;
              chunkQueue = chunkQueue.then(async () => {
                if (chunkError) return;
                try {
                  await onChunk(chunk);
                } catch (err) {
                  chunkError = err;
                  sendAbort();
                }
              });
            }
          : null,
      };

      pending.set(id, entry);
      if (!writeFrame({ t: 'req', id, m: method, p: params }, { allowDuringShutdown })) {
        pending.delete(id);
        clearTimeout(timer);
        entry.cleanupAbort();
        reject(new Error(`Extension worker RPC "${method}" could not be transmitted.`));
      }
    });
  }

  async function dispose() {
    if (disposePromise) return disposePromise;
    disposePromise = (async () => {
      intentionalShutdown = true;
      closed = true;
      if (!exited) {
        try {
          await callWorker('sys.shutdown', {}, { timeoutMs: Math.min(disposeTimeoutMs, 1500), allowDuringShutdown: true });
        } catch {}
      }
      try { child.stdin?.end(); } catch {}
      if (!exited) {
        await Promise.race([
          exitWait,
          new Promise(resolve => {
            const t = setTimeout(resolve, 400);
            t.unref?.();
          }),
        ]);
      }
      if (!exited) {
        try { child.kill('SIGTERM'); } catch {}
        await Promise.race([
          exitWait,
          new Promise(resolve => {
            const t = setTimeout(resolve, Math.max(200, disposeTimeoutMs - 400));
            t.unref?.();
          }),
        ]);
      }
      if (!exited) {
        try { child.kill('SIGKILL'); } catch {}
        await Promise.race([
          exitWait,
          new Promise(resolve => {
            const t = setTimeout(resolve, 1000);
            t.unref?.();
          }),
        ]);
      }
      rejectAllPending(`Extension worker "${contract.id}" disposed.`);
    })();
    return disposePromise;
  }

  let initOutcome;
  try {
    initOutcome = await callWorker('sys.init', {
      contract,
      entryUrl,
      config,
      hasSecretsService: Boolean(boundSecrets),
    }, { timeoutMs: bootTimeoutMs });
  } catch (error) {
    await dispose().catch(() => {});
    throw error;
  }

  const regs = initOutcome?.registrations || { providers: [], hooks: [], policyRules: [], panels: [] };

  const providerProxies = (regs.providers || []).map(prov => {
    const cachedScopes = new Map(Array.isArray(prov.initialScopes) ? prov.initialScopes : []);
    const cachedEnabled = new Map(Array.isArray(prov.initialEnabled) ? prov.initialEnabled : []);

    const refreshCachedMeta = (scopesEntries, enabledEntries) => {
      if (Array.isArray(scopesEntries)) {
        cachedScopes.clear();
        for (const [k, v] of scopesEntries) {
          if (typeof k === 'string' && Array.isArray(v)) cachedScopes.set(k, v);
        }
      }
      if (Array.isArray(enabledEntries)) {
        cachedEnabled.clear();
        for (const [k, v] of enabledEntries) {
          if (typeof k === 'string') cachedEnabled.set(k, Boolean(v));
        }
      }
    };

    const proxy = {
      id: prov.name,
      executionBoundary: 'out-of-process',
      getToolScopes() {
        return new Map(cachedScopes);
      },
      getSummaryCounts(seen = new Set()) {
        if (crashed || closed) return { count: 0, total: 0 };
        let count = 0;
        for (const tool of cachedScopes.keys()) {
          if (typeof tool !== 'string' || !tool.startsWith('mcp__') || seen.has(tool)) continue;
          if (cachedEnabled.has(tool) && !cachedEnabled.get(tool)) continue;
          seen.add(tool);
          count++;
        }
        return { count };
      },
      async ownsTool(toolName) {
        if (crashed || closed || typeof toolName !== 'string') return false;
        try {
          return Boolean(await callWorker('provider.ownsTool', { name: prov.name, toolName }));
        } catch {
          return false;
        }
      },
      async getScopesForTool(toolName) {
        if (crashed || closed) return null;
        try {
          const scopes = await callWorker('provider.getScopesForTool', { name: prov.name, toolName });
          if (Array.isArray(scopes)) cachedScopes.set(toolName, scopes);
          return scopes;
        } catch {
          return null;
        }
      },
      async checkToolEnabled(toolName) {
        if (crashed || closed) {
          return {
            enabled: false,
            capability: 'worker_crashed',
            reason: `Out-of-process extension worker "${contract.id}" is unavailable.`,
          };
        }
        try {
          const verdict = await callWorker('provider.checkToolEnabled', { name: prov.name, toolName });
          if (verdict && typeof verdict === 'object') {
            cachedEnabled.set(toolName, verdict.enabled === true);
            return verdict;
          }
          return { enabled: false, capability: 'unavailable', reason: 'Invalid provider capability verdict.' };
        } catch {
          return {
            enabled: false,
            capability: 'worker_error',
            reason: `Failed to query out-of-process extension worker "${contract.id}".`,
          };
        }
      },
      async getApprovalContext(toolName) {
        if (crashed || closed) {
          throw new Error(`Extension approval context unavailable (${contract.id} worker closed).`);
        }
        return callWorker('provider.getApprovalContext', { name: prov.name, toolName });
      },
      async listTools(options = {}) {
        if (crashed || closed) return [];
        const res = await callWorker('provider.listTools', { name: prov.name }, { signal: options?.signal });
        refreshCachedMeta(res?.scopes, res?.enabled);
        return Array.isArray(res?.tools) ? res.tools : [];
      },
      async callTool(toolName, args = {}, options = {}) {
        if (crashed || closed) {
          return { content: [{ type: 'text', text: `Extension worker "${contract.id}" is unavailable.` }], isError: true };
        }
        const wireOptions = {
          ...(options?.execution !== undefined ? { execution: options.execution } : {}),
          ...(options?.authorization !== undefined ? { authorization: options.authorization } : {}),
          ...(options?.requestId !== undefined ? { requestId: options.requestId } : {}),
          ...(options?.rpcId !== undefined ? { rpcId: options.rpcId } : {}),
        };
        return callWorker('provider.callTool', { name: prov.name, toolName, args, options: wireOptions }, {
          timeoutMs: callToolTimeoutMs,
          signal: options?.signal,
        });
      },
      health() {
        return {
          status: crashed ? 'crashed' : closed ? 'closed' : 'ready',
          executionBoundary: 'out-of-process',
          pid: child.pid ?? null,
        };
      },
      close() {
        return dispose();
      },
    };

    if (prov.supportsStream) {
      proxy.callToolStream = async (toolName, args = {}, options = {}) => {
        if (crashed || closed) {
          throw new Error(`Extension worker "${contract.id}" stream unavailable.`);
        }
        const wireOptions = {
          ...(options?.execution !== undefined ? { execution: options.execution } : {}),
          ...(options?.authorization !== undefined ? { authorization: options.authorization } : {}),
          ...(options?.requestId !== undefined ? { requestId: options.requestId } : {}),
        };
        return callWorker('provider.callToolStream', { name: prov.name, toolName, args, options: wireOptions }, {
          timeoutMs: callToolTimeoutMs,
          signal: options?.signal,
          onChunk: options?.emit,
        });
      };
    }

    return { name: prov.name, impl: Object.freeze(proxy) };
  });

  const hookProxies = (regs.hooks || []).map(h => {
    const handler = h.phase === 'before'
      ? async value => {
          if (crashed || closed) {
            return {
              ...(value && typeof value === 'object' ? value : {}),
              blocked: true,
              code: 'EXTENSION_WORKER_CRASHED',
              rule: contract.id,
              reason: `Out-of-process extension "${contract.id}" crashed or stopped (fail-closed).`,
            };
          }
          try {
            const ret = await callWorker('hook.run', { hookId: h.hookId, value: stripSignalForWire(value) }, { signal: value?.signal });
            return applySafeHookDecision(value, ret);
          } catch (error) {
            return {
              ...(value && typeof value === 'object' ? value : {}),
              blocked: true,
              code: 'EXTENSION_HOOK_FAILED',
              rule: contract.id,
              reason: error?.message || `Out-of-process extension "${contract.id}" hook failed (fail-closed).`,
            };
          }
        }
      : async (value, meta) => {
          if (value && typeof value === 'object' && !Array.isArray(value) && value.blocked === true) {
            return value;
          }
          if (crashed || closed) {
            return {
              blocked: true,
              code: 'EXTENSION_WORKER_CRASHED',
              rule: contract.id,
              reason: `Out-of-process extension "${contract.id}" crashed or stopped during output check (fail-closed).`,
            };
          }
          try {
            const ret = await callWorker('hook.run', {
              hookId: h.hookId,
              value,
              meta: stripSignalForWire(meta),
            }, { signal: meta?.signal });
            if (ret === undefined) return undefined;
            if (value?.blocked === true) return value;
            return ret;
          } catch (error) {
            return {
              blocked: true,
              code: 'EXTENSION_HOOK_FAILED',
              rule: contract.id,
              reason: error?.message || `Out-of-process extension "${contract.id}" after-hook failed (fail-closed).`,
            };
          }
        };

    return { slot: h.slot, phase: h.phase, order: h.order, handler };
  });

  const policyProxies = (regs.policyRules || []).map(rule => ({
    name: rule.name,
    impl: Object.freeze({
      order: rule.order,
      async evaluate(evalCtx) {
        if (crashed || closed) {
          return {
            decision: 'deny',
            code: 'POLICY_RULE_ERROR',
            capability: 'worker_crashed',
            reason: `Out-of-process policy extension "${contract.id}" is unavailable (fail-closed).`,
          };
        }
        try {
          const safeEvalCtx = {
            requestId: evalCtx?.requestId,
            toolName: evalCtx?.toolName,
            providerName: evalCtx?.providerName,
            body: evalCtx?.body,
            authorization: evalCtx?.authorization,
          };
          return await callWorker('policy.evaluate', { name: rule.name, evalCtx: safeEvalCtx }, { signal: evalCtx?.signal });
        } catch {
          return {
            decision: 'deny',
            code: 'POLICY_RULE_ERROR',
            capability: 'worker_error',
            reason: `Out-of-process policy extension "${contract.id}" failed (fail-closed).`,
          };
        }
      },
    }),
  }));

  const panelProxies = (regs.panels || []).map(p => ({
    name: p.name,
    decl: validateConsolePanelDecl({
      id: p.id,
      title: p.title,
      subtitle: p.subtitle,
      category: p.category,
      order: p.order,
      executionBoundary: 'out-of-process',
      ...(p.hasGetSnapshot
        ? {
            async getSnapshot(ctx = {}) {
              if (crashed || closed) {
                return {
                  status: 'error',
                  summary: [{ label: '运行状态', value: 'crashed', tone: 'err' }],
                  notices: [{ tone: 'err', text: `进程外扩展 "${contract.id}" 已退出或停止。` }],
                };
              }
              return callWorker('panel.snapshot', { name: p.name }, { timeoutMs: 5000, signal: ctx?.signal });
            },
          }
        : {}),
    }),
  }));

  return Object.freeze({
    pid: child.pid ?? null,
    name: initOutcome?.name || contract.id,
    providers: providerProxies,
    hooks: hookProxies,
    policyRules: policyProxies,
    panels: panelProxies,
    isCrashed: () => crashed,
    stderrTail: () => stderrTail,
    dispose,
  });
}
