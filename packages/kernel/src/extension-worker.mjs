// SPDX-License-Identifier: AGPL-3.0-only
// This file is part of LoomWard (织盾) and is licensed under GNU AGPLv3 with Additional Terms (see LICENSE and LICENSE-ADDITIONAL_TERMS-zh-CN.md; ref: LICENSE-ADDITIONAL_TERMS-en.md).
// Isolated OS child-process entrypoint for executionBoundary="out-of-process" extension units.
// Captures the raw stdout stream immediately so accidental plugin console.log() writes never corrupt stdio NDJSON RPC framing.
import { StringDecoder } from 'node:string_decoder';
import {
  CLOSED_SLOTS,
  PLUGIN_SECRETS_SLOT,
  ROOT_ONLY_SERVICES,
  SlotError,
  VAULT_SLOT,
  validateConsolePanelDecl,
  validateContractDecl,
} from '@loomward/shared';

const rawWriteStdout = process.stdout.write.bind(process.stdout);
process.stdout.write = process.stderr.write.bind(process.stderr);

const MAX_RPC_LINE_BYTES = 4 * 1024 * 1024;
const PARENT_CALL_TIMEOUT_MS = 15_000;
const CLOSED_SLOT_SET = new Set(CLOSED_SLOTS);
const ROOT_ONLY_SET = new Set(ROOT_ONLY_SERVICES);

let initialized = false;
let shuttingDown = false;
let nextOutboundId = 1;
let unitContract = null;

const providers = new Map();
const hooks = new Map();
const policyRules = new Map();
const panels = new Map();
const disposers = [];
const activeRequests = new Map();
const pendingParentCalls = new Map();

function writeFrame(frame) {
  let encoded;
  try {
    encoded = JSON.stringify(frame);
  } catch {
    return false;
  }
  const byteLen = Buffer.byteLength(encoded, 'utf8');
  if (byteLen > MAX_RPC_LINE_BYTES) {
    return false;
  }
  rawWriteStdout(encoded + '\n');
  return true;
}

function sendError(id, err) {
  const payload = {
    message: typeof err?.message === 'string' && err.message ? err.message : 'Worker operation failed.',
    ...(typeof err?.code === 'string' ? { code: err.code } : {}),
    ...(typeof err?.rule === 'string' ? { rule: err.rule } : {}),
    ...(typeof err?.name === 'string' ? { name: err.name } : {}),
  };
  if (!writeFrame({ t: 'res', id, ok: false, e: payload })) {
    writeFrame({ t: 'res', id, ok: false, e: { message: 'Response error exceeded RPC frame budget.' } });
  }
}

function sendSuccess(id, result) {
  if (!writeFrame({ t: 'res', id, ok: true, ...(result !== undefined ? { r: result } : {}) })) {
    writeFrame({ t: 'res', id, ok: false, e: { message: 'Response payload could not be serialized within RPC frame budget.' } });
  }
}

function sendEvent(method, params) {
  writeFrame({ t: 'evt', m: method, p: params });
}

function callParent(method, params = {}, timeoutMs = PARENT_CALL_TIMEOUT_MS) {
  if (shuttingDown) {
    return Promise.reject(new Error('Extension worker is shutting down.'));
  }
  const id = nextOutboundId++;
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      pendingParentCalls.delete(id);
      reject(new Error(`Parent RPC call "${method}" timed out.`));
    }, timeoutMs);
    timer.unref?.();
    pendingParentCalls.set(id, { resolve, reject, timer });
    if (!writeFrame({ t: 'req', id, m: method, p: params })) {
      clearTimeout(timer);
      pendingParentCalls.delete(id);
      reject(new Error(`Parent RPC request "${method}" exceeded frame budget.`));
    }
  });
}

function createSecretsRpcFacade() {
  return Object.freeze({
    describeKeys: () => callParent('secrets.describeKeys', {}),
    hasSecret: key => callParent('secrets.hasSecret', { key }),
    getSecret: key => callParent('secrets.getSecret', { key }),
    buildChildEnvBindings: mapping => callParent('secrets.buildChildEnvBindings', { mapping }),
  });
}

function extractInjectNames(inject) {
  if (!inject) return [];
  if (Array.isArray(inject)) return inject.filter(x => typeof x === 'string');
  if (typeof inject === 'object') {
    const out = [];
    for (const [k, v] of Object.entries(inject)) {
      if (k === 'required' || k === 'optional') {
        if (Array.isArray(v)) out.push(...v.filter(x => typeof x === 'string'));
      } else {
        out.push(k);
      }
    }
    return out;
  }
  return [];
}

function snapshotProviderMetadata(impl) {
  const initialScopes = [];
  const initialEnabled = [];
  const rawScopes = typeof impl.getToolScopes === 'function' ? impl.getToolScopes() : null;
  if (rawScopes instanceof Map) {
    for (const [toolName, scopes] of rawScopes.entries()) {
      if (typeof toolName !== 'string' || !Array.isArray(scopes)) continue;
      initialScopes.push([toolName, [...scopes]]);
      const enabled = typeof impl.checkToolEnabled === 'function'
        ? Boolean(impl.checkToolEnabled(toolName)?.enabled)
        : true;
      initialEnabled.push([toolName, enabled]);
    }
  }
  return {
    initialScopes,
    initialEnabled,
    supportsStream: typeof impl.callToolStream === 'function',
  };
}

function buildWorkerContext(contract, hasSecretsService) {
  const registeredProviders = [];
  const registeredHooks = [];
  const registeredPolicies = [];
  const registeredPanels = [];
  let nextHookSeq = 1;

  const assertReadableService = name => {
    if (typeof name !== 'string' || !name) {
      throw new SlotError(`Unit ${contract.id} cannot query non-string service name.`);
    }
    if (name === VAULT_SLOT || CLOSED_SLOT_SET.has(name) || ROOT_ONLY_SET.has(name)) {
      throw new SlotError(`Unit ${contract.id} is forbidden from accessing service: ${name}.`);
    }
    if (!contract.consumes.includes(name)) {
      throw new SlotError(`Unit ${contract.id} did not declare read dependency on service: ${name}.`);
    }
  };

  const slotHandles = Object.create(null);
  slotHandles['tool:provider@1'] = Object.freeze({
    name: 'tool:provider@1',
    register(name, impl) {
      if (!contract.registers.some(r => r.slot === 'tool:provider@1' && r.name === name)) {
        throw new SlotError(`Unit ${contract.id} did not declare register write edge: tool:provider@1#${name}.`);
      }
      if (!impl || (typeof impl !== 'object' && typeof impl !== 'function')) {
        throw new SlotError(`Provider "${name}" must be an object.`);
      }
      if (providers.has(name)) {
        throw new SlotError(`Provider "${name}" is already registered.`);
      }
      providers.set(name, impl);
      const meta = snapshotProviderMetadata(impl);
      registeredProviders.push({ name, ...meta });
      return () => {
        if (providers.get(name) === impl) providers.delete(name);
      };
    },
  });

  for (const mechSlot of ['tool:invoke@1', 'tool:stream@1']) {
    slotHandles[mechSlot] = Object.freeze({
      name: mechSlot,
      hook(phase, handler, opts = {}) {
        if (!['before', 'after'].includes(phase)) {
          throw new SlotError(`Worker mechanism slot ${mechSlot} forbids phase: ${String(phase)}.`);
        }
        if (typeof handler !== 'function') {
          throw new SlotError('Hook handler must be a function.');
        }
        if (!contract.writes.hooks.some(h => h.slot === mechSlot && h.phase === phase)) {
          throw new SlotError(`Unit ${contract.id} did not declare hook write edge: ${mechSlot}@${phase}.`);
        }
        const hookId = `${mechSlot}:${phase}:${nextHookSeq++}`;
        const order = Number.isFinite(opts?.order) ? Math.trunc(opts.order) : 100;
        const entry = { slot: mechSlot, phase, hookId, order, handler };
        hooks.set(hookId, entry);
        registeredHooks.push({ slot: mechSlot, phase, hookId, order });
        return () => {
          hooks.delete(hookId);
        };
      },
    });
  }

  slotHandles['policy:rule@1'] = Object.freeze({
    name: 'policy:rule@1',
    register(name, impl) {
      if (!contract.registers.some(r => r.slot === 'policy:rule@1' && r.name === name)) {
        throw new SlotError(`Unit ${contract.id} did not declare register write edge: policy:rule@1#${name}.`);
      }
      if (!impl || typeof impl.evaluate !== 'function') {
        throw new SlotError(`Policy rule "${name}" must provide an evaluate function.`);
      }
      if (policyRules.has(name)) {
        throw new SlotError(`Policy rule "${name}" is already registered.`);
      }
      policyRules.set(name, impl);
      registeredPolicies.push({ name, order: Number.isFinite(impl.order) ? Math.trunc(impl.order) : 100 });
      return () => {
        if (policyRules.get(name) === impl) policyRules.delete(name);
      };
    },
  });

  slotHandles['console:panel@1'] = Object.freeze({
    name: 'console:panel@1',
    register(name, rawDecl) {
      if (!contract.registers.some(r => r.slot === 'console:panel@1' && r.name === name)) {
        throw new SlotError(`Unit ${contract.id} did not declare register write edge: console:panel@1#${name}.`);
      }
      const decl = validateConsolePanelDecl(rawDecl);
      if (panels.has(name)) {
        throw new SlotError(`Console panel "${name}" is already registered.`);
      }
      panels.set(name, decl);
      registeredPanels.push({
        name,
        id: decl.id,
        title: decl.title,
        subtitle: decl.subtitle,
        category: decl.category,
        order: decl.order,
        executionBoundary: 'out-of-process',
        hasGetSnapshot: typeof decl.getSnapshot === 'function',
      });
      return () => {
        if (panels.get(name) === decl) panels.delete(name);
      };
    },
  });

  if (hasSecretsService && contract.consumes.includes(PLUGIN_SECRETS_SLOT)) {
    slotHandles[PLUGIN_SECRETS_SLOT] = createSecretsRpcFacade();
  }

  const ctx = Object.create(null);
  ctx.get = name => {
    assertReadableService(name);
    return slotHandles[name];
  };
  ctx.effect = (fn, _label) => {
    if (typeof fn !== 'function') {
      throw new SlotError(`Unit ${contract.id} ctx.effect requires a function.`);
    }
    const cleanup = fn();
    if (typeof cleanup === 'function') {
      disposers.push(cleanup);
      return cleanup;
    }
    return () => {};
  };
  ctx.on = (event, fn) => {
    if (event === 'dispose' && typeof fn === 'function') {
      disposers.push(fn);
    }
    return () => {};
  };
  ctx.intercept = name => {
    throw new SlotError(`Unit ${contract.id} cannot call ctx.intercept(${String(name)}) across out-of-process boundary.`);
  };
  ctx.isolate = () => {
    throw new SlotError(`Unit ${contract.id} cannot call ctx.isolate across out-of-process boundary.`);
  };
  ctx.provide = name => {
    throw new SlotError(`Unit ${contract.id} cannot call ctx.provide(${String(name)}) across out-of-process boundary.`);
  };

  const proxy = new Proxy(Object.create(null), {
    getPrototypeOf: () => null,
    setPrototypeOf: () => false,
    ownKeys: () => ['get', 'effect', 'on', 'intercept', 'isolate', 'provide'],
    get(_target, prop) {
      if (typeof prop === 'symbol') return undefined;
      if (Object.hasOwn(ctx, prop)) return ctx[prop];
      return ctx.get(prop);
    },
    set: () => false,
    deleteProperty: () => false,
  });

  return {
    proxy,
    registrations: () => ({
      providers: registeredProviders,
      hooks: registeredHooks,
      policyRules: registeredPolicies,
      panels: registeredPanels,
    }),
  };
}

async function runShutdown() {
  if (shuttingDown) return;
  shuttingDown = true;
  for (const entry of activeRequests.values()) {
    try { entry.controller.abort(); } catch {}
  }
  activeRequests.clear();
  while (disposers.length) {
    const fn = disposers.pop();
    try { await fn(); } catch {}
  }
  for (const impl of providers.values()) {
    if (typeof impl?.close === 'function') {
      try { await impl.close(); } catch {}
    }
  }
  providers.clear();
  hooks.clear();
  policyRules.clear();
  panels.clear();
}

async function handleRequest(id, method, params) {
  if (method === 'sys.init') {
    if (initialized) {
      throw new Error('Extension worker already initialized.');
    }
    const { contract: rawContract, entryUrl, config, hasSecretsService } = params || {};
    if (typeof entryUrl !== 'string' || !entryUrl.startsWith('file://')) {
      throw new Error('Extension worker requires a valid local file:// module URL.');
    }
    unitContract = validateContractDecl(rawContract);
    if (unitContract.kind !== 'extension-plugin' || unitContract.executionBoundary !== 'out-of-process') {
      throw new Error('Extension worker only hosts out-of-process extension plugins.');
    }
    const mod = await import(entryUrl);
    const applyFn = typeof mod === 'function'
      ? mod
      : (mod && typeof mod === 'object' && typeof mod.apply === 'function' ? mod.apply : null);
    if (!applyFn) {
      throw new Error('Extension plugin missing apply function.');
    }
    const modInject = mod && (typeof mod === 'object' || typeof mod === 'function') ? mod.inject : undefined;
    if (modInject) {
      for (const reqName of extractInjectNames(modInject)) {
        if (
          reqName === VAULT_SLOT
          || CLOSED_SLOT_SET.has(reqName)
          || ROOT_ONLY_SET.has(reqName)
          || !unitContract.consumes.includes(reqName)
        ) {
          throw new SlotError(`Extension unit ${unitContract.id} inject references undeclared or forbidden service: ${reqName}.`);
        }
      }
    }
    const built = buildWorkerContext(unitContract, Boolean(hasSecretsService));
    await applyFn(built.proxy, config ?? {});
    initialized = true;
    return {
      name: (mod && (typeof mod === 'object' || typeof mod === 'function') && mod.name) || unitContract.id,
      registrations: built.registrations(),
    };
  }

  if (method === 'sys.shutdown') {
    await runShutdown();
    return { ok: true };
  }

  if (!initialized) {
    throw new Error('Extension worker is not initialized.');
  }

  const controller = new AbortController();
  activeRequests.set(id, { controller });
  try {
    switch (method) {
      case 'provider.ownsTool': {
        const impl = providers.get(params?.name);
        if (!impl || typeof impl.ownsTool !== 'function') return false;
        return Boolean(await impl.ownsTool(params.toolName));
      }
      case 'provider.getScopesForTool': {
        const impl = providers.get(params?.name);
        if (!impl) return null;
        if (typeof impl.getScopesForTool === 'function') {
          return await impl.getScopesForTool(params.toolName);
        }
        const scopes = typeof impl.getToolScopes === 'function' ? await impl.getToolScopes() : null;
        return scopes instanceof Map ? (scopes.get(params.toolName) ?? null) : null;
      }
      case 'provider.getToolScopes': {
        const impl = providers.get(params?.name);
        const scopes = impl && typeof impl.getToolScopes === 'function' ? await impl.getToolScopes() : null;
        return scopes instanceof Map ? [...scopes.entries()] : [];
      }
      case 'provider.checkToolEnabled': {
        const impl = providers.get(params?.name);
        if (!impl || typeof impl.checkToolEnabled !== 'function') {
          return { enabled: false, capability: 'unavailable', reason: 'Tool provider unavailable.' };
        }
        return await impl.checkToolEnabled(params.toolName);
      }
      case 'provider.getApprovalContext': {
        const impl = providers.get(params?.name);
        if (!impl) return null;
        return typeof impl.getApprovalContext === 'function'
          ? await impl.getApprovalContext(params.toolName)
          : (impl.approvalContext ?? null);
      }
      case 'provider.listTools': {
        const impl = providers.get(params?.name);
        if (!impl || typeof impl.listTools !== 'function') {
          return { tools: [], scopes: [], enabled: [] };
        }
        const tools = await impl.listTools({ signal: controller.signal });
        const meta = snapshotProviderMetadata(impl);
        return {
          tools: Array.isArray(tools) ? tools : [],
          scopes: meta.initialScopes,
          enabled: meta.initialEnabled,
        };
      }
      case 'provider.callTool': {
        const impl = providers.get(params?.name);
        if (!impl || typeof impl.callTool !== 'function') {
          throw new Error('Tool provider callTool handler is unavailable.');
        }
        const opts = { ...(params?.options || {}), signal: controller.signal };
        return await impl.callTool(params.toolName, params.args ?? {}, opts);
      }
      case 'provider.callToolStream': {
        const impl = providers.get(params?.name);
        if (!impl || typeof impl.callToolStream !== 'function') {
          throw new Error('Tool provider callToolStream handler is unavailable.');
        }
        const opts = {
          ...(params?.options || {}),
          signal: controller.signal,
          emit: async chunk => {
            sendEvent('stream.chunk', { id, chunk });
          },
        };
        return await impl.callToolStream(params.toolName, params.args ?? {}, opts);
      }
      case 'provider.health': {
        const impl = providers.get(params?.name);
        if (!impl) return { status: 'closed', executionBoundary: 'out-of-process' };
        return typeof impl.health === 'function'
          ? await impl.health()
          : { status: 'ready', executionBoundary: 'out-of-process' };
      }
      case 'hook.run': {
        const entry = hooks.get(params?.hookId);
        if (!entry) {
          return {
            blocked: true,
            code: 'EXTENSION_HOOK_MISSING',
            rule: unitContract?.id || 'extension',
            reason: 'Registered hook handler is missing in extension worker.',
          };
        }
        if (entry.phase === 'before') {
          const val = params?.value && typeof params.value === 'object' && !Array.isArray(params.value)
            ? Object.freeze({ ...params.value, signal: controller.signal })
            : params?.value;
          const res = await entry.handler(val);
          if (res && typeof res === 'object' && !Array.isArray(res)) {
            const clean = { ...res };
            delete clean.signal;
            return clean;
          }
          return res;
        }
        const meta = params?.meta && typeof params.meta === 'object' && !Array.isArray(params.meta)
          ? Object.freeze({ ...params.meta, signal: controller.signal })
          : params?.meta;
        const res = await entry.handler(params?.value, meta);
        if (res && typeof res === 'object' && !Array.isArray(res)) {
          const clean = { ...res };
          delete clean.signal;
          return clean;
        }
        return res;
      }
      case 'policy.evaluate': {
        const impl = policyRules.get(params?.name);
        if (!impl) {
          return { decision: 'deny', code: 'POLICY_RULE_ERROR', capability: 'worker', reason: 'Missing policy rule.' };
        }
        const evalCtx = Object.freeze({
          ...(params?.evalCtx || {}),
          signal: controller.signal,
        });
        return await impl.evaluate(evalCtx);
      }
      case 'panel.snapshot': {
        const decl = panels.get(params?.name);
        if (!decl || typeof decl.getSnapshot !== 'function') {
          return { status: 'idle', summary: [] };
        }
        return await decl.getSnapshot({ signal: controller.signal });
      }
      default:
        throw new Error(`Unknown worker RPC method: ${String(method)}`);
    }
  } finally {
    activeRequests.delete(id);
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

  if (frame.t === 'res' && typeof frame.id === 'number') {
    const pending = pendingParentCalls.get(frame.id);
    if (!pending) return;
    pendingParentCalls.delete(frame.id);
    clearTimeout(pending.timer);
    if (frame.ok) {
      pending.resolve(frame.r);
    } else {
      const err = new Error(frame.e?.message || 'Parent RPC failed.');
      if (frame.e?.code) err.code = frame.e.code;
      pending.reject(err);
    }
    return;
  }

  if (frame.t === 'evt' && frame.m === 'req.abort') {
    const reqId = frame.p?.id;
    const active = activeRequests.get(reqId);
    if (active) {
      try { active.controller.abort(); } catch {}
    }
    return;
  }

  if (frame.t === 'req' && typeof frame.id === 'number' && typeof frame.m === 'string') {
    const reqId = frame.id;
    const isShutdown = frame.m === 'sys.shutdown';
    void handleRequest(reqId, frame.m, frame.p)
      .then(result => {
        sendSuccess(reqId, result);
        if (isShutdown) {
          setImmediate(() => process.exit(0));
        }
      })
      .catch(error => {
        sendError(reqId, error);
        if (isShutdown) {
          setImmediate(() => process.exit(0));
        }
      });
  }
}

const decoder = new StringDecoder('utf8');
let buffer = '';

process.stdin.on('data', chunk => {
  buffer += typeof chunk === 'string' ? chunk : decoder.write(chunk);
  if (Buffer.byteLength(buffer, 'utf8') > MAX_RPC_LINE_BYTES) {
    void runShutdown().finally(() => process.exit(1));
    return;
  }
  let nlIdx;
  while ((nlIdx = buffer.indexOf('\n')) !== -1) {
    const line = buffer.slice(0, nlIdx).replace(/\r$/, '');
    buffer = buffer.slice(nlIdx + 1);
    if (line) handleInboundFrame(line);
  }
});

process.stdin.on('end', () => {
  void runShutdown().finally(() => process.exit(0));
});

process.stdin.resume();
