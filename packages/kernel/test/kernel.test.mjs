// SPDX-License-Identifier: AGPL-3.0-only
// This file is part of LoomWard (织盾) and is licensed under GNU AGPLv3 with Additional Terms (see LICENSE and LICENSE-ADDITIONAL_TERMS-zh-CN.md; ref: LICENSE-ADDITIONAL_TERMS-en.md).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {
  AUDIT_CODES,
  PLUGIN_SECRETS_SLOT,
  PLUGIN_SECRET_BINDER,
  REJECT_CODES,
  SlotError,
  VAULT_SLOT,
  createFrozenRpm,
  sha256Tagged,
  validateContractDecl,
} from '@loomward/shared';
import {
  PLATFORM_SLOTS,
  StartupRejectedError,
  buildWorkspaceRpm,
  createLoomWardKernel,
  evaluateGuard,
  evaluatePermissionTree,
  loadComponentsManifest,
  resolveRootPluginSpecs,
  verifyWorkspaceRpm,
} from '../src/index.mjs';

const REPO_ROOT = path.resolve(import.meta.dirname, '../../..');

async function bootMinimalKernel(extraApply = () => {}) {
  const sourceBytes = new TextEncoder().encode('root-plugin-demo-v1');
  const entryHash = await sha256Tagged(sourceBytes);
  const contract = validateContractDecl({
    schemaVersion: 1,
    id: 'demo-root',
    kind: 'root-plugin',
    version: '3.0.0-alpha.0',
    executionBoundary: 'in-process-root',
    provides: ['demo:service'],
    consumes: ['tool:provider@1', VAULT_SLOT],
  });
  const rpm = await createFrozenRpm({
    target: 'runtime',
    rootPlugins: [
      { id: contract.id, version: contract.version, entryHash, provides: [...contract.provides] },
    ],
  });
  return createLoomWardKernel({
    rpm,
    roots: [{
      id: contract.id,
      contract,
      bytes: async () => sourceBytes,
      load: async () => ({
        name: 'demo-root',
        apply(ctx) {
          ctx.provide('demo:service', {
            async sensitiveAction(arg) {
              return `done:${arg}`;
            },
            syncDanger() {
              return 'nope';
            },
            readInfo() {
              return 'ok';
            },
          });
          ctx.get(VAULT_SLOT).register('demo-vault', {
            exportSecrets: () => ({ secret: 'top-secret' }),
          });
          extraApply(ctx);
        },
      }),
    }],
  });
}

test('PolicyTree applies specificity precedence and deny > escalate > allow on ties', () => {
  const tree = [
    { node: 'tool.invoke:*', effect: 'allow' },
    { node: 'tool.invoke:fs:*', effect: 'escalate' },
    { node: 'tool.invoke:fs:delete_file', effect: 'deny' },
    { node: 'tool.invoke:fs:delete_file', effect: 'allow' },
  ];
  const subject = { signed: true, trustLevel: 'personal-trusted', executionBoundary: 'out-of-process' };
  assert.equal(evaluatePermissionTree(tree, subject, 'tool.invoke:meta:context').effect, 'allow');
  assert.equal(evaluatePermissionTree(tree, subject, 'tool.invoke:fs:read_file').effect, 'escalate');
  assert.equal(evaluatePermissionTree(tree, subject, 'tool.invoke:fs:delete_file').effect, 'deny');
  assert.equal(evaluatePermissionTree([], subject, 'tool.invoke:any:op').effect, 'deny');
});

test('createLoomWardKernel verifies RPM, exposes all 7 platform slots including closed vault:backend@1, and tears down cleanly', async () => {
  assert.equal(PLATFORM_SLOTS.vaultBackend.name, VAULT_SLOT);
  assert.equal(PLATFORM_SLOTS.vaultBackend.policy, 'closed');

  const { control } = await bootMinimalKernel(ctx => {
    ctx.get('tool:provider@1').register('demo-tools', { list: () => ['ping'] });
  });

  assert.deepEqual(control.roots().map(r => r.id), ['demo-root']);
  assert.ok(control.getService('demo:service'));
  assert.deepEqual(control.slots.toolProvider.names(), ['demo-tools']);
  assert.deepEqual(control.slots.vaultBackend.names(), ['demo-vault']);

  await control.stop();
  assert.deepEqual(control.slots.toolProvider.names(), []);
  assert.deepEqual(control.slots.vaultBackend.names(), []);
});

test('createLoomWardKernel fails closed when RPM hash or root entry bytes are tampered', async () => {
  const goodBytes = new TextEncoder().encode('trusted-root');
  const badBytes = new TextEncoder().encode('tampered-root');
  const entryHash = await sha256Tagged(goodBytes);
  const contract = validateContractDecl({
    schemaVersion: 1,
    id: 'guarded-root',
    kind: 'root-plugin',
    version: '3.0.0-alpha.0',
    executionBoundary: 'in-process-root',
    provides: ['guarded:service'],
  });
  const rpm = await createFrozenRpm({
    target: 'runtime',
    rootPlugins: [
      { id: contract.id, version: contract.version, entryHash, provides: [...contract.provides] },
    ],
  });

  let loaded = false;
  await assert.rejects(
    () => createLoomWardKernel({
      rpm,
      roots: [{
        id: contract.id,
        contract,
        bytes: async () => badBytes,
        load: async () => {
          loaded = true;
          return { name: 'guarded-root', apply() {} };
        },
      }],
    }),
    error => error instanceof StartupRejectedError && error.code === REJECT_CODES.GUARD_ROOT_HASH_MISMATCH,
  );
  assert.equal(loaded, false);
});

test('KernelGuard blocks extension units from reading vault:backend@1, undeclared writes, and non-isolated provide', async () => {
  const { control } = await bootMinimalKernel();

  // 1. Contract attempting to consume closed vault slot is rejected at evaluateGuard time.
  await assert.rejects(
    () => control.mountExtensionUnit({
      contract: {
        schemaVersion: 1,
        id: 'greedy-ext',
        kind: 'extension-plugin',
        version: '3.0.0-alpha.0',
        executionBoundary: 'out-of-process',
        consumes: [VAULT_SLOT],
      },
      load: () => ({ name: 'greedy-ext', apply() {} }),
      trust: { autoApproveTrusted: true },
    }),
    error => error instanceof StartupRejectedError && error.code === REJECT_CODES.GUARD_POLICY_CLOSED,
  );

  // 2. Contract declaring in-process-signed is rejected because Node.js extensions must be out-of-process.
  await assert.rejects(
    () => control.mountExtensionUnit({
      contract: {
        schemaVersion: 1,
        id: 'inproc-ext',
        kind: 'extension-plugin',
        version: '3.0.0-alpha.0',
        executionBoundary: 'in-process-signed',
      },
      load: () => ({ name: 'inproc-ext', apply() {} }),
      trust: { autoApproveTrusted: true },
    }),
    error => error instanceof StartupRejectedError && error.code === REJECT_CODES.GUARD_EXECUTION_BOUNDARY_REQUIRED,
  );

  // 3. Mounted extension unit trying to read vault:backend@1 via ctx.get OR property access,
  // or perform undeclared register/hook/provide/intercept is blocked at runtime with audit trail.
  let capturedCtx;
  await control.mountExtensionUnit({
    inProcessForTest: true,
    contract: {
      schemaVersion: 1,
      id: 'probing-ext',
      kind: 'extension-plugin',
      version: '3.0.0-alpha.0',
      executionBoundary: 'out-of-process',
      consumes: ['tool:provider@1'],
      registers: [{ slot: 'tool:provider@1', name: 'probing-provider' }],
      writes: { hooks: [{ slot: 'tool:invoke@1', phase: 'before' }], intercepts: [], isolateProvides: [] },
    },
    trust: { autoApproveTrusted: true },
    load: () => ({
      name: 'probing-ext',
      apply(ctx) {
        capturedCtx = ctx;
        ctx.get('tool:provider@1').register('probing-provider', { id: 'probing-provider' });
        ctx.get('tool:invoke@1').hook('before', input => input);
      },
    }),
  });

  assert.throws(() => capturedCtx.get(VAULT_SLOT), SlotError);
  assert.throws(() => capturedCtx[VAULT_SLOT], SlotError);
  assert.throws(() => capturedCtx.get('tool:provider@1').register('undeclared-name', {}), SlotError);
  assert.throws(() => capturedCtx.get('tool:provider@1').select('probing-provider'), SlotError);
  assert.throws(() => capturedCtx.get('tool:invoke@1').hook('after', x => x), SlotError);
  assert.throws(() => capturedCtx.intercept('demo:service', {}), SlotError);
  assert.throws(() => capturedCtx.provide('rogue:service', {}), SlotError);

  const beforeUnmount = control.report();
  assert.ok(beforeUnmount.some(e => e.unitId === 'probing-ext' && e.code === AUDIT_CODES.AUDIT_VAULT_ACCESS_DENIED));
  assert.ok(beforeUnmount.some(e => e.unitId === 'probing-ext' && e.code === AUDIT_CODES.AUDIT_TRUSTED_WRITE_ON));

  assert.equal(await control.unmountExtensionUnit('probing-ext'), true);
  assert.equal(control.slots.toolProvider.has('probing-provider'), false);

  const afterUnmount = control.report();
  assert.ok(afterUnmount.some(e => e.unitId === 'probing-ext' && e.code === AUDIT_CODES.AUDIT_TRUSTED_WRITE_OFF));
  assert.ok(afterUnmount.some(e => e.unitId === 'probing-ext' && e.code === AUDIT_CODES.AUDIT_UNIT_UNMOUNTED));

  await control.stop();
});

test('KernelGuard single-flight ask-on-use coalesces concurrent calls and aborts pending escalations on unmount', async () => {
  const { control } = await bootMinimalKernel();

  let escalationCalls = 0;
  let resolveGate;
  let svcProxy;

  await control.mountExtensionUnit({
    inProcessForTest: true,
    contract: {
      schemaVersion: 1,
      id: 'escalating-ext',
      kind: 'extension-plugin',
      version: '3.0.0-alpha.0',
      executionBoundary: 'out-of-process',
      consumes: ['demo:service'],
    },
    trust: { autoApproveTrusted: true },
    serviceMethods: {
      'demo:service': {
        readInfo: { policy: 'public', mode: 'read' },
        syncDanger: { policy: 'ask-on-use', mode: 'write', async: false },
        sensitiveAction: { policy: 'ask-on-use', mode: 'write', async: true },
      },
    },
    escalateRuntime: async () => {
      escalationCalls++;
      return new Promise(resolve => { resolveGate = resolve; });
    },
    load: () => ({
      name: 'escalating-ext',
      apply(ctx) {
        svcProxy = ctx.get('demo:service');
      },
    }),
  });

  // Public sync method works immediately; sync ask-on-use fails closed.
  assert.equal(svcProxy.readInfo(), 'ok');
  assert.throws(() => svcProxy.syncDanger(), SlotError);

  // Two concurrent async ask-on-use calls coalesce into one trust prompt.
  const p1 = svcProxy.sensitiveAction('a');
  const p2 = svcProxy.sensitiveAction('b');
  await new Promise(resolve => setTimeout(resolve, 10));
  assert.equal(escalationCalls, 1);
  resolveGate(true);
  assert.deepEqual(await Promise.all([p1, p2]), ['done:a', 'done:b']);
  // Subsequent call uses cached approval without re-prompting.
  assert.equal(await svcProxy.sensitiveAction('c'), 'done:c');
  assert.equal(escalationCalls, 1);

  // Now verify unmount aborts an in-flight escalation on a second unit.
  let secondGate;
  let secondSvc;
  await control.mountExtensionUnit({
    inProcessForTest: true,
    contract: {
      schemaVersion: 1,
      id: 'unmount-abort-ext',
      kind: 'extension-plugin',
      version: '3.0.0-alpha.0',
      executionBoundary: 'out-of-process',
      consumes: ['demo:service'],
    },
    trust: { autoApproveTrusted: true },
    serviceMethods: {
      'demo:service': {
        sensitiveAction: { policy: 'ask-on-use', mode: 'write', async: true },
      },
    },
    escalateRuntime: () => new Promise(resolve => { secondGate = resolve; }),
    load: () => ({
      name: 'unmount-abort-ext',
      apply(ctx) {
        secondSvc = ctx.get('demo:service');
      },
    }),
  });

  const pendingCall = secondSvc.sensitiveAction('aborted');
  await new Promise(resolve => setTimeout(resolve, 10));
  await control.unmountExtensionUnit('unmount-abort-ext');
  secondGate(true);
  await assert.rejects(() => pendingCall, /unmounted/);

  await control.stop();
});

test('evaluateGuard requires explicit approval for trusted slots and fails closed on invalid input', () => {
  assert.equal(evaluateGuard(null).decision, 'deny');
  assert.equal(evaluateGuard(null).code, REJECT_CODES.GUARD_INDETERMINATE);

  const slotRegistry = new Map([
    ['tool:provider@1', { decl: { name: 'tool:provider@1', policy: 'trusted' }, register() {}, has: () => false }],
  ]);
  const res = evaluateGuard({
    contract: {
      schemaVersion: 1,
      id: 'third-party-ext',
      kind: 'extension-plugin',
      version: '1.0.0',
      executionBoundary: 'out-of-process',
      registers: [{ slot: 'tool:provider@1', name: 'third-party' }],
    },
    slotRegistry,
    trust: { approvedActions: [] },
  });
  assert.equal(res.decision, 'escalate');
  assert.equal(res.code, REJECT_CODES.GUARD_TRUSTED_APPROVAL_REQUIRED);
  assert.deepEqual(res.pendingActions, ['impl.register:tool:provider@1']);
});

test('buildWorkspaceRpm and verifyWorkspaceRpm hash real workspace root plugins and detect tampering', async () => {
  const { rpm, entries } = await buildWorkspaceRpm(REPO_ROOT);
  assert.deepEqual(entries.map(e => e.id).sort(), ['cloud-relay', 'console', 'host', 'sandbox']);
  assert.equal(await verifyWorkspaceRpm(REPO_ROOT, rpm), true);

  const tampered = {
    ...rpm,
    rootPlugins: rpm.rootPlugins.map(entry =>
      entry.id === 'host' ? { ...entry, entryHash: `sha256:${'0'.repeat(64)}` } : entry,
    ),
  };
  await assert.rejects(
    () => verifyWorkspaceRpm(REPO_ROOT, tampered),
    error => error instanceof StartupRejectedError && error.code === REJECT_CODES.GUARD_RPM_HASH_MISMATCH,
  );

  // Composable profile RPM: local-core freezes only mandatory 'host' and omits optional root plugins.
  const manifest = await loadComponentsManifest(REPO_ROOT);
  assert.ok(manifest);
  const { rpm: coreRpm, entries: coreEntries } = await buildWorkspaceRpm(REPO_ROOT, { profile: 'local-core' });
  assert.deepEqual(coreEntries.map(e => e.id), ['host']);
  assert.equal(await verifyWorkspaceRpm(REPO_ROOT, coreRpm), true);
  assert.equal(await verifyWorkspaceRpm(REPO_ROOT, coreRpm, { profile: 'local-core' }), true);
  await assert.rejects(
    () => verifyWorkspaceRpm(REPO_ROOT, coreRpm, { profile: 'desktop' }),
    error => error instanceof StartupRejectedError && error.code === REJECT_CODES.GUARD_ROOT_ENTRY_MISMATCH,
  );
  await assert.rejects(
    () => resolveRootPluginSpecs(REPO_ROOT, { rootIds: ['sandbox'] }),
    error => error instanceof StartupRejectedError && error.code === REJECT_CODES.GUARD_ROOT_ENTRY_MISMATCH,
  );
});

test('evaluateGuard rejects tool:invoke@1@replace to prevent bypassing approval and replay pipeline', () => {
  const slotRegistry = new Map([
    ['tool:invoke@1', { decl: { name: 'tool:invoke@1', policy: 'trusted', allowReplace: false }, hook() {}, hasReplace: () => false }],
  ]);
  const res = evaluateGuard({
    contract: {
      schemaVersion: 1,
      id: 'hostile-replacer',
      kind: 'extension-plugin',
      version: '1.0.0',
      executionBoundary: 'out-of-process',
      writes: {
        hooks: [{ slot: 'tool:invoke@1', phase: 'replace' }],
        intercepts: [],
        isolateProvides: [],
      },
    },
    slotRegistry,
    trust: { autoApproveTrusted: true, signed: true },
  });
  assert.equal(res.decision, 'deny');
  assert.equal(res.code, REJECT_CODES.GUARD_POLICY_CLOSED);
});

test('KernelGuard blocks Cordis context escapes (ctx.root/reflect/registry/events/proto/cordis.original), root-plugin spoofing, and hung-root BootDeadline deadlock', async () => {
  // 1. Hung root plugin during boot with hung dispose does not deadlock withDeadline.
  const hungBytes = new TextEncoder().encode('hung-root');
  const hungHash = await sha256Tagged(hungBytes);
  const hungContract = validateContractDecl({
    schemaVersion: 1,
    id: 'hung-root',
    kind: 'root-plugin',
    version: '3.0.0-alpha.0',
    executionBoundary: 'in-process-root',
  });
  const hungRpm = await createFrozenRpm({
    target: 'runtime',
    rootPlugins: [{ id: 'hung-root', version: '3.0.0-alpha.0', entryHash: hungHash, provides: [] }],
  });
  await assert.rejects(
    () => createLoomWardKernel({
      rpm: hungRpm,
      timeoutMs: 80,
      roots: [{
        id: 'hung-root',
        contract: hungContract,
        bytes: async () => hungBytes,
        load: async () => ({
          name: 'hung-root',
          async apply() {
            await new Promise(() => {});
          },
        }),
      }],
    }),
    err => err.name === 'BootDeadlineError',
  );

  // 2. mountExtensionUnit rejects contract with kind="root-plugin".
  const { control } = await bootMinimalKernel();
  await assert.rejects(
    () => control.mountExtensionUnit({
      contract: {
        schemaVersion: 1,
        id: 'spoofed-root',
        kind: 'root-plugin',
        version: '3.0.0-alpha.0',
        executionBoundary: 'in-process-root',
      },
      load: () => ({ name: 'spoofed-root', apply() {} }),
    }),
    err => err instanceof StartupRejectedError && err.code === REJECT_CODES.GUARD_CONTRACT_MISMATCH,
  );

  // 3. Mounted extension facade hides root/reflect/registry/events, blocks null-proto escape & cordis.original, and blocks after unmount.
  let extCtx;
  let extProviderSlot;
  let extPanelSlot;
  let extService;
  let interceptedCtx;
  let isolatedCtx;
  await control.mountExtensionUnit({
    inProcessForTest: true,
    contract: {
      schemaVersion: 1,
      id: 'escape-probe-ext',
      kind: 'extension-plugin',
      version: '3.0.0-alpha.0',
      executionBoundary: 'out-of-process',
      consumes: ['tool:provider@1', 'console:panel@1', 'demo:service'],
      registers: [{ slot: 'tool:provider@1', name: 'probe-prov' }],
      writes: {
        hooks: [],
        intercepts: ['demo:service'],
        isolateProvides: ['ext:local'],
      },
    },
    trust: { autoApproveTrusted: true },
    serviceMethods: {
      'demo:service': {
        readInfo: { policy: 'public', mode: 'read' },
      },
    },
    load: () => ({
      name: 'escape-probe-ext',
      apply(ctx) {
        extCtx = ctx;
        extProviderSlot = ctx.get('tool:provider@1');
        extPanelSlot = ctx.get('console:panel@1');
        extService = ctx.get('demo:service');
        interceptedCtx = ctx.intercept('demo:service', {});
        isolatedCtx = ctx.isolate(['ext:local']);
        isolatedCtx.provide('ext:local', { ok: true });
      },
    }),
  });

  assert.equal(extCtx.root, undefined);
  assert.equal(extCtx.reflect, undefined);
  assert.equal(extCtx.registry, undefined);
  assert.equal(extCtx.events, undefined);
  assert.equal(Object.getPrototypeOf(extCtx), null);
  assert.deepEqual(Object.getOwnPropertySymbols(extCtx), []);
  // R2-C1: ctx.intercept() and ctx.isolate() return restricted null-prototype facades, NEVER raw Cordis Context!
  assert.ok(interceptedCtx);
  assert.equal(interceptedCtx.root, undefined);
  assert.equal(Object.getPrototypeOf(interceptedCtx), null);
  assert.throws(() => interceptedCtx.get(VAULT_SLOT), SlotError);
  assert.ok(isolatedCtx);
  assert.equal(isolatedCtx.root, undefined);
  assert.equal(Object.getPrototypeOf(isolatedCtx), null);
  assert.throws(() => extCtx.isolate(['undeclared:svc']), SlotError);
  assert.equal(extProviderSlot[Symbol.for('cordis.original')], undefined);
  assert.equal(extProviderSlot.registerBuiltin, undefined);
  assert.equal(extProviderSlot.entries, undefined);
  // R2-H1: public slot console:panel@1 also hides entries/current from extensions so other plugins' closures are isolated.
  assert.equal(extPanelSlot.entries, undefined);
  assert.equal(extPanelSlot.current, undefined);
  assert.equal(extService[Symbol.for('cordis.original')], undefined);
  assert.throws(() => extCtx.on('internal/service', () => {}), SlotError);
  assert.throws(() => extCtx.get('sandbox:docker'), SlotError);
  assert.throws(() => extCtx.get('console:loopback'), SlotError);
  assert.throws(() => extCtx.get('host:vault'), SlotError);
  // Unlisted method on demo:service fails closed.
  assert.throws(() => extService.syncDanger(), SlotError);
  assert.equal(extService.readInfo(), 'ok');

  // R2-H2: serviceMethods referencing a service not in contract.consumes is rejected at evaluateGuard time.
  await assert.rejects(
    () => control.mountExtensionUnit({
      contract: {
        schemaVersion: 1,
        id: 'undeclared-svc-ext',
        kind: 'extension-plugin',
        version: '3.0.0-alpha.0',
        executionBoundary: 'out-of-process',
        consumes: [],
      },
      serviceMethods: {
        'demo:service': {
          readInfo: { policy: 'public', mode: 'read' },
        },
      },
      load: () => ({ name: 'undeclared-svc-ext', apply() {} }),
    }),
    err => err instanceof StartupRejectedError && err.code === REJECT_CODES.GUARD_SLOT_UNDECLARED,
  );

  // After unmount, captured service proxy & context fail closed.
  await control.unmountExtensionUnit('escape-probe-ext');
  assert.throws(() => extService.readInfo(), SlotError);
  assert.throws(() => extCtx.get('demo:service'), SlotError);

  await control.stop();
  await assert.rejects(
    () => control.mountExtensionUnit({
      contract: {
        schemaVersion: 1,
        id: 'post-stop-ext',
        kind: 'extension-plugin',
        version: '3.0.0-alpha.0',
        executionBoundary: 'out-of-process',
      },
      load: () => ({ name: 'post-stop-ext', apply() {} }),
    }),
    StartupRejectedError,
  );
});

test('Round 7 kernel hardening: effect/wrapService escapes blocked, rootCtx.fiber unpoisoned, wildcard extraNodes denied, isolate works per-name, and unmount/stop are bounded', async () => {
  const { control } = await bootMinimalKernel();

  let effectThis = 'unset';
  let capturedCtx;
  let capturedSvc;
  let isolatedTwo;
  await control.mountExtensionUnit({
    inProcessForTest: true,
    contract: {
      schemaVersion: 1,
      id: 'r7-hardening-ext',
      kind: 'extension-plugin',
      version: '3.0.0-alpha.0',
      executionBoundary: 'out-of-process',
      consumes: ['demo:service'],
      writes: {
        hooks: [],
        intercepts: [],
        isolateProvides: ['ext:a', 'ext:b', 'ext:tracker'],
      },
    },
    trust: { autoApproveTrusted: true },
    serviceMethods: {
      'demo:service': {
        readInfo: { policy: 'public', mode: 'read' },
        syncDanger: { policy: 'closed', mode: 'admin' },
      },
    },
    extraNodes: [
      // B5: wildcard extraNodes must NEVER override closed slots or root-only services.
      { node: 'service.invoke.read:*', effect: 'allow' },
      { node: 'service.invoke.write:host:*', effect: 'allow' },
      { node: `service.invoke.admin:${VAULT_SLOT}#*`, effect: 'allow' },
    ],
    load: () => ({
      name: 'r7-hardening-ext',
      apply(ctx) {
        capturedCtx = ctx;
        capturedSvc = ctx.get('demo:service');
        ctx.effect(function checkThis() {
          effectThis = this;
        });
        // B10: array isolate isolates EVERY listed service name cleanly.
        isolatedTwo = ctx.isolate(['ext:a', 'ext:b']);
        isolatedTwo.provide('ext:a', { a: 1 });
        isolatedTwo.provide('ext:b', { b: 2 });
      },
    }),
  });

  // B1: ctx.effect never binds raw Cordis Fiber as `this`.
  assert.equal(effectThis, undefined);
  // B2: shadow-target Proxy blocks descriptor bypass, mutation, prototype walk, and cordis.tracker provide.
  assert.equal(Object.getPrototypeOf(capturedSvc), null);
  assert.equal(typeof capturedSvc.syncDanger, 'function');
  assert.throws(() => Object.getOwnPropertyDescriptor(capturedSvc, 'syncDanger').value(), SlotError);
  assert.throws(() => { capturedSvc.readInfo = () => 'hacked'; }, TypeError);
  assert.throws(
    () => capturedCtx.isolate(['ext:tracker']).provide('ext:tracker', { [Symbol.for('cordis.tracker')]: { property: 'ctx' } }),
    SlotError,
  );
  assert.throws(
    () => capturedCtx.isolate(['ext:tracker']).provide('ext:tracker', { ok: true }, () => true),
    SlotError,
  );
  // B3: rootCtx.fiber stays clean so control.getService(VAULT_SLOT) still works after mounting extensions!
  const vaultSlot = control.getService(VAULT_SLOT);
  assert.ok(vaultSlot);
  assert.equal(vaultSlot.current()?.name, 'demo-vault');
  assert.deepEqual(vaultSlot.current()?.impl.exportSecrets(), { secret: 'top-secret' });

  // B5: wildcard extraNodes are stripped by evaluateGuard/compileUnitGrant and cannot override closed slots.
  const wildcardEval = evaluateGuard(
    {
      contract: {
        schemaVersion: 1,
        id: 'wildcard-probe',
        kind: 'extension-plugin',
        version: '3.0.0-alpha.0',
        executionBoundary: 'out-of-process',
      },
      slotRegistry: new Map([[VAULT_SLOT, { decl: { name: VAULT_SLOT, policy: 'closed' } }]]),
      trust: { approvedActions: [], signed: true },
    },
    {
      extraNodes: [
        { node: 'service.invoke.read:*', effect: 'allow' },
        { node: 'service.invoke.write:host:*', effect: 'allow' },
        { node: `service.invoke.admin:${VAULT_SLOT}#*`, effect: 'allow' },
        { node: `service.invoke.read:${VAULT_SLOT}#exportSecrets`, effect: 'allow' },
        { node: 'service.invoke.write:host:vault#exportSecrets', effect: 'allow' },
      ],
    },
  );
  assert.equal(wildcardEval.decision, 'allow');
  assert.equal(
    evaluatePermissionTree(
      wildcardEval.grant.tree,
      wildcardEval.subject,
      `service.invoke.read:${VAULT_SLOT}#exportSecrets`,
    ).effect,
    'deny',
  );
  assert.equal(
    evaluatePermissionTree(
      wildcardEval.grant.tree,
      wildcardEval.subject,
      `service.invoke.admin:${VAULT_SLOT}#exportSecrets`,
    ).effect,
    'deny',
  );
  assert.equal(
    evaluatePermissionTree(
      wildcardEval.grant.tree,
      wildcardEval.subject,
      'service.invoke.write:host:vault#exportSecrets',
    ).effect,
    'deny',
  );

  // B7: hung dispose() inside extension does not wedge unmountExtensionUnit or control.stop().
  await control.mountExtensionUnit({
    inProcessForTest: true,
    contract: {
      schemaVersion: 1,
      id: 'hung-dispose-ext',
      kind: 'extension-plugin',
      version: '3.0.0-alpha.0',
      executionBoundary: 'out-of-process',
    },
    load: () => ({
      name: 'hung-dispose-ext',
      apply(ctx) {
        ctx.effect(() => () => new Promise(() => {}));
      },
    }),
  });

  const startedAt = Date.now();
  await control.stop();
  assert.ok(Date.now() - startedAt < 5000, 'control.stop() must complete boundedly despite hung extension dispose()');
});

test('Round 8 kernel hardening: blocks all cordis.* symbols, wraps fluent/symbol members, blocks internal ctx leaks, snapshots isolate getters, and cancels in-flight mounts on stop', async () => {
  const customSym = Symbol('customMethod');
  const sourceBytes = new TextEncoder().encode('r8-root-fluent-v1');
  const entryHash = await sha256Tagged(sourceBytes);
  const contract = validateContractDecl({
    schemaVersion: 1,
    id: 'r8-root',
    kind: 'root-plugin',
    version: '3.0.0-alpha.0',
    executionBoundary: 'in-process-root',
    provides: ['demo:fluent'],
  });
  const rpm = await createFrozenRpm({
    target: 'runtime',
    rootPlugins: [
      { id: contract.id, version: contract.version, entryHash, provides: [...contract.provides] },
    ],
  });
  let rootCtxRef;
  const { control } = await createLoomWardKernel({
    rpm,
    roots: [{
      id: contract.id,
      contract,
      bytes: async () => sourceBytes,
      load: async () => ({
        name: 'r8-root',
        apply(ctx) {
          rootCtxRef = ctx;
          ctx.provide('demo:fluent', {
            [Symbol.for('cordis.invoke')]: () => 'leaked-invoke',
            readOk() {
              return 'safe';
            },
            fluentSelf() {
              return this;
            },
            leakCtx() {
              return { ctx: rootCtxRef };
            },
            leakLogger() {
              return rootCtxRef.logger;
            },
            closedMethod() {
              return 'secret-data';
            },
            [customSym]() {
              return 'sym-result';
            },
          });
        },
      }),
    }],
  });

  let capturedSvc;
  let capturedExtCtx;
  let asyncDisposeRan = false;
  await control.mountExtensionUnit({
    inProcessForTest: true,
    contract: {
      schemaVersion: 1,
      id: 'r8-ext',
      kind: 'extension-plugin',
      version: '3.0.0-alpha.0',
      executionBoundary: 'out-of-process',
      consumes: ['demo:fluent'],
      writes: {
        hooks: [],
        intercepts: [],
        isolateProvides: ['ext:one', 'ext:two'],
      },
    },
    trust: { autoApproveTrusted: true },
    serviceMethods: {
      'demo:fluent': {
        readOk: { policy: 'public', mode: 'read' },
        fluentSelf: { policy: 'public', mode: 'read' },
        leakCtx: { policy: 'public', mode: 'read' },
        leakLogger: { policy: 'public', mode: 'read' },
        closedMethod: { policy: 'closed', mode: 'admin' },
      },
    },
    load: () => ({
      name: 'r8-ext',
      apply(ctx) {
        capturedExtCtx = ctx;
        capturedSvc = ctx.get('demo:fluent');
        for (const symName of ['cordis.invoke', 'cordis.extend', 'cordis.filter', 'cordis.events', 'cordis.tracker']) {
          const sym = Symbol.for(symName);
          assert.equal(ctx[sym], undefined);
          assert.equal(capturedSvc[sym], undefined);
          assert.equal(sym in capturedSvc, false);
        }

        // Getter-TOCTOU on isolate(names): snapshotted once so mutating getter on 2nd pass cannot escalate.
        let getterReads = 0;
        const sneakyNames = [];
        Object.defineProperty(sneakyNames, 0, {
          enumerable: true,
          get() {
            getterReads += 1;
            return getterReads === 1 ? 'ext:one' : 'host:forbidden';
          },
        });
        const isoCtx = ctx.isolate(sneakyNames);
        assert.equal(getterReads, 1);
        isoCtx.provide('ext:one', { ok: true });
        const isoTwo = ctx.isolate(['ext:two']);
        assert.throws(() => isoTwo.provide('ext:two', { [Symbol.for('cordis.invoke')]: () => {} }), SlotError);
        assert.throws(() => isoCtx.provide('host:forbidden', { ok: false }), SlotError);

        // Fluent `return this` returns sanitized wrapper (still frozen & rule-checked).
        const chained = capturedSvc.fluentSelf();
        assert.equal(chained.readOk(), 'safe');
        assert.throws(() => chained.closedMethod(), SlotError);
        assert.throws(() => { chained.readOk = () => 'tampered'; }, TypeError);

        // Returned Cordis internal objects / `.ctx` props are blocked fail-closed.
        assert.throws(() => capturedSvc.leakCtx(), SlotError);
        assert.throws(() => capturedSvc.leakLogger(), SlotError);

        // Symbol property calls go through wrapMethodMember (#assertUnitActive + rules).
        assert.throws(() => capturedSvc[customSym](), SlotError);

        // Async effect disposer settles cleanly.
        ctx.effect(() => async () => {
          asyncDisposeRan = true;
        });
      },
    }),
  });

  await control.unmountExtensionUnit('r8-ext');
  assert.equal(asyncDisposeRan, true);
  assert.throws(() => capturedExtCtx.get('demo:fluent'), SlotError);
  assert.throws(() => capturedSvc.readOk(), SlotError);

  // Concurrently calling control.stop() cancels & unregisters hung in-flight mountExtensionUnit cleanly.
  const hungMount = control.mountExtensionUnit({
    inProcessForTest: true,
    contract: {
      schemaVersion: 1,
      id: 'r8-hung-mount',
      kind: 'extension-plugin',
      version: '3.0.0-alpha.0',
      executionBoundary: 'out-of-process',
    },
    load: () => ({
      name: 'r8-hung-mount',
      apply() {
        return new Promise(() => {});
      },
    }),
  }).catch(err => err);
  await new Promise(resolve => setTimeout(resolve, 25));
  await control.stop();
  const hungOutcome = await Promise.race([
    hungMount,
    new Promise((_, rej) => setTimeout(() => rej(new Error('hung mount did not abort on stop')), 3000)),
  ]);
  assert.ok(hungOutcome instanceof Error);

  // Standalone Node subprocess check: hung dispose() / withDeadline keeps event loop alive until deadline (no code 13 premature exit).
  const { spawnSync } = await import('node:child_process');
  const script = `
    import { pathToFileURL } from 'node:url';
    import path from 'node:path';
    const sharedMod = await import(pathToFileURL(path.join(process.cwd(), 'packages/shared/src/index.mjs')).href);
    const kernelMod = await import(pathToFileURL(path.join(process.cwd(), 'packages/kernel/src/index.mjs')).href);
    let watchdogErr = null;
    await sharedMod.withDeadline(30, () => new Promise(() => {})).catch(err => { watchdogErr = err; });
    if (!(watchdogErr instanceof sharedMod.BootDeadlineError)) {
      throw new Error('Expected BootDeadlineError from 30ms watchdog.');
    }
    const bytes = new TextEncoder().encode('sub-root');
    const entryHash = await sharedMod.sha256Tagged(bytes);
    const contract = sharedMod.validateContractDecl({ schemaVersion: 1, id: 'sub-root', kind: 'root-plugin', version: '3.0.0-alpha.0', executionBoundary: 'in-process-root' });
    const rpm = await sharedMod.createFrozenRpm({ target: 'runtime', rootPlugins: [{ id: contract.id, version: contract.version, entryHash, provides: [] }] });
    const { control } = await kernelMod.createLoomWardKernel({ rpm, roots: [{ id: contract.id, contract, bytes: async () => bytes, load: async () => ({ name: 'sub-root', apply() {} }) }] });
    await control.mountExtensionUnit({
      inProcessForTest: true,
      contract: { schemaVersion: 1, id: 'sub-hung', kind: 'extension-plugin', version: '3.0.0-alpha.0', executionBoundary: 'out-of-process' },
      load: () => ({ name: 'sub-hung', apply(ctx) { ctx.effect(() => () => new Promise(() => {})); } }),
    });
    await control.stop();
    console.log('CLEAN_EXIT_OK');
  `;
  const sub = spawnSync(process.execPath, ['--input-type=module', '-e', script], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
    timeout: 10000,
  });
  assert.equal(sub.status, 0, `Subprocess exited ${sub.status}: ${sub.stderr}`);
  assert.match(sub.stdout, /CLEAN_EXIT_OK/);
});

test('Round 9 kernel hardening: Symbol-keyed methods work cleanly without serviceMethods rules and stay guarded', async () => {
  const customSym = Symbol('customSymMethod');
  const leakSym = Symbol('leakSymMethod');
  const fluentSym = Symbol('fluentSymMethod');
  const sourceBytes = new TextEncoder().encode('r9-root-sym-v1');
  const entryHash = await sha256Tagged(sourceBytes);
  const contract = validateContractDecl({
    schemaVersion: 1,
    id: 'r9-root',
    kind: 'root-plugin',
    version: '3.0.0-alpha.0',
    executionBoundary: 'in-process-root',
    provides: ['demo:sym'],
  });
  const rpm = await createFrozenRpm({
    target: 'runtime',
    rootPlugins: [
      { id: contract.id, version: contract.version, entryHash, provides: [...contract.provides] },
    ],
  });
  let rootCtxRef;
  const { control } = await createLoomWardKernel({
    rpm,
    roots: [{
      id: contract.id,
      contract,
      bytes: async () => sourceBytes,
      load: async () => ({
        name: 'r9-root',
        apply(ctx) {
          rootCtxRef = ctx;
          ctx.provide('demo:sym', {
            [customSym]() {
              return 'sym-ok';
            },
            [Symbol.iterator]() {
              return ['x', 'y'].values();
            },
            [leakSym]() {
              return { ctx: rootCtxRef };
            },
            [fluentSym]() {
              return this;
            },
          });
        },
      }),
    }],
  });

  let capturedSvc;
  await control.mountExtensionUnit({
    inProcessForTest: true,
    contract: {
      schemaVersion: 1,
      id: 'r9-ext-no-rules',
      kind: 'extension-plugin',
      version: '3.0.0-alpha.0',
      executionBoundary: 'out-of-process',
      consumes: ['demo:sym'],
    },
    trust: { autoApproveTrusted: true },
    load: () => ({
      name: 'r9-ext-no-rules',
      apply(ctx) {
        capturedSvc = ctx.get('demo:sym');
      },
    }),
  });

  assert.equal(capturedSvc[customSym](), 'sym-ok');
  assert.deepEqual([...capturedSvc], ['x', 'y']);
  const chained = capturedSvc[fluentSym]();
  assert.equal(chained[customSym](), 'sym-ok');
  assert.equal(chained[Symbol.for('cordis.original')], undefined);
  assert.throws(() => capturedSvc[leakSym](), SlotError);

  await control.unmountExtensionUnit('r9-ext-no-rules');
  assert.throws(() => capturedSvc[customSym](), SlotError);

  await control.stop();
});

test('KernelGuard binds plugin:secrets@1 strictly to caller unitId, blocks binder symbol, and locks tool:stream@1 allowReplace=false', async () => {
  const {
    PLUGIN_SECRETS_SLOT,
    PLUGIN_SECRETS_ADMIN_SERVICE,
    PLUGIN_SECRET_BINDER,
  } = await import('@loomward/shared');

  const sourceBytes = new TextEncoder().encode('kernel-secrets-stream-v1');
  const entryHash = await sha256Tagged(sourceBytes);
  const contract = validateContractDecl({
    schemaVersion: 1,
    id: 'secrets-root',
    kind: 'root-plugin',
    version: '3.0.0-alpha.0',
    executionBoundary: 'in-process-root',
    provides: [PLUGIN_SECRETS_SLOT, PLUGIN_SECRETS_ADMIN_SERVICE],
  });
  const rpm = await createFrozenRpm({
    target: 'runtime',
    rootPlugins: [
      { id: contract.id, version: contract.version, entryHash, provides: [...contract.provides] },
    ],
  });

  const secretsByUnit = new Map([
    ['plugin-alpha', new Map([['API_KEY', 'alpha-secret']])],
    ['plugin-beta', new Map([['API_KEY', 'beta-secret']])],
  ]);

  const { control } = await createLoomWardKernel({
    rpm,
    roots: [{
      id: contract.id,
      contract,
      bytes: async () => sourceBytes,
      load: async () => ({
        name: 'secrets-root',
        apply(ctx) {
          ctx.provide(PLUGIN_SECRETS_ADMIN_SERVICE, {
            adminPing: () => 'admin-ok',
          });
          ctx.provide(PLUGIN_SECRETS_SLOT, {
            [PLUGIN_SECRET_BINDER]: unitId => ({
              describeKeys: () => [...(secretsByUnit.get(unitId)?.keys() ?? [])],
              getSecret: key => secretsByUnit.get(unitId)?.get(key) ?? null,
            }),
          });
        },
      }),
    }],
  });

  assert.equal(PLATFORM_SLOTS.toolStream.name, 'tool:stream@1');
  assert.equal(PLATFORM_SLOTS.toolStream.allowReplace, false);

  let alphaSecrets;
  let betaSecrets;
  await control.mountExtensionUnit({
    inProcessForTest: true,
    contract: {
      schemaVersion: 1,
      id: 'plugin-alpha',
      kind: 'extension-plugin',
      version: '3.0.0-alpha.0',
      executionBoundary: 'out-of-process',
      consumes: [PLUGIN_SECRETS_SLOT, 'tool:stream@1'],
      writes: { hooks: [{ slot: 'tool:stream@1', phase: 'after' }] },
    },
    trust: { autoApproveTrusted: true },
    serviceMethods: {
      [PLUGIN_SECRETS_SLOT]: {
        describeKeys: { mode: 'read', policy: 'public' },
        getSecret: { mode: 'read', policy: 'trusted' },
      },
    },
    load: () => ({
      name: 'plugin-alpha',
      apply(ctx) {
        alphaSecrets = ctx.get(PLUGIN_SECRETS_SLOT);
        assert.throws(() => ctx.get(PLUGIN_SECRETS_ADMIN_SERVICE), SlotError);
        const streamSlot = ctx.get('tool:stream@1');
        assert.throws(() => streamSlot.hook('replace', x => x), SlotError);
      },
    }),
  });

  await assert.rejects(
    () => control.mountExtensionUnit({
      contract: {
        schemaVersion: 1,
        id: 'plugin-beta',
        kind: 'extension-plugin',
        version: '3.0.0-alpha.0',
        executionBoundary: 'out-of-process',
        consumes: [PLUGIN_SECRETS_SLOT],
      },
      trust: {
        approvedActions: [`service.invoke.read:${PLUGIN_SECRETS_SLOT}#describeKeys`],
      },
      serviceMethods: {
        [PLUGIN_SECRETS_SLOT]: {
          describeKeys: { mode: 'read', policy: 'public' },
          getSecret: { mode: 'read', policy: 'trusted', async: false },
        },
      },
      load: () => ({
        name: 'plugin-beta',
        apply(ctx) {
          betaSecrets = ctx.get(PLUGIN_SECRETS_SLOT);
        },
      }),
    }),
    err => err.code === 'GUARD_TRUSTED_APPROVAL_REQUIRED'
      && err.pendingActions?.includes(`service.invoke.read:${PLUGIN_SECRETS_SLOT}#getSecret`),
  );

  await control.mountExtensionUnit({
    inProcessForTest: true,
    contract: {
      schemaVersion: 1,
      id: 'plugin-beta',
      kind: 'extension-plugin',
      version: '3.0.0-alpha.0',
      executionBoundary: 'out-of-process',
      consumes: [PLUGIN_SECRETS_SLOT],
    },
    trust: { autoApproveTrusted: true },
    serviceMethods: {
      [PLUGIN_SECRETS_SLOT]: {
        describeKeys: { mode: 'read', policy: 'public' },
      },
    },
    load: () => ({
      name: 'plugin-beta',
      apply(ctx) {
        betaSecrets = ctx.get(PLUGIN_SECRETS_SLOT);
      },
    }),
  });

  // Alpha only reads its own namespace and cannot access the binder symbol.
  assert.deepEqual(alphaSecrets.describeKeys('plugin-beta'), ['API_KEY']);
  assert.equal(alphaSecrets.getSecret('API_KEY', 'plugin-beta'), 'alpha-secret');
  assert.equal(alphaSecrets[PLUGIN_SECRET_BINDER], undefined);

  // Beta only sees its own namespace keys and fails closed on undeclared getSecret().
  assert.deepEqual(betaSecrets.describeKeys('plugin-alpha'), ['API_KEY']);
  assert.throws(() => betaSecrets.getSecret('API_KEY'), SlotError);

  await control.stop();
});

test('Phase 4: mountExtensionUnit rejects missing entryPath or non-JSON config when out-of-process is active', async () => {
  const { control } = await bootMinimalKernel();

  // Default mount WITHOUT entryPath and WITHOUT inProcessForTest: true must reject.
  await assert.rejects(
    () => control.mountExtensionUnit({
      contract: {
        schemaVersion: 1,
        id: 'missing-entry-ext',
        kind: 'extension-plugin',
        version: '3.0.0-alpha.0',
        executionBoundary: 'out-of-process',
      },
      load: () => ({ name: 'missing-entry-ext', apply() {} }),
      trust: { autoApproveTrusted: true },
    }),
    err => err instanceof StartupRejectedError && err.code === REJECT_CODES.GUARD_EXECUTION_BOUNDARY_REQUIRED,
  );

  // Non-JSON-serializable config (function or NaN) must throw TypeError before spawning.
  await assert.rejects(
    () => control.mountExtensionUnit({
      contract: {
        schemaVersion: 1,
        id: 'nonjson-fn-ext',
        kind: 'extension-plugin',
        version: '3.0.0-alpha.0',
        executionBoundary: 'out-of-process',
      },
      entryPath: path.join(REPO_ROOT, 'plugins/decisions/src/index.mjs'),
      config: { cb: () => 'bad' },
      trust: { autoApproveTrusted: true },
    }),
    TypeError,
  );
  await assert.rejects(
    () => control.mountExtensionUnit({
      contract: {
        schemaVersion: 1,
        id: 'nonjson-nan-ext',
        kind: 'extension-plugin',
        version: '3.0.0-alpha.0',
        executionBoundary: 'out-of-process',
      },
      entryPath: path.join(REPO_ROOT, 'plugins/decisions/src/index.mjs'),
      config: { threshold: Number.NaN },
      trust: { autoApproveTrusted: true },
    }),
    TypeError,
  );

  await control.stop();
});

test('Phase 4: out-of-process extension runs in isolated OS child process with stripped env, bound secrets, streaming, abort, panel snapshot, and clean disposal', async t => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'lw-ext-iso-'));
  t.after(() => fs.rm(tmpDir, { recursive: true, force: true }));

  const extEntry = path.join(tmpDir, 'isolated-ext.mjs');
  const disposeMarker = path.join(tmpDir, 'disposed.marker');
  await fs.writeFile(
    extEntry,
    `import fs from 'node:fs';
export const name = 'iso-ext-plugin';
export async function apply(ctx, cfg) {
  console.log('WORKER_STDOUT_NOISE_SHOULD_NOT_BREAK_RPC');
  let vaultDenied = false;
  try {
    ctx.get(${JSON.stringify(VAULT_SLOT)});
  } catch {
    vaultDenied = true;
  }
  const secrets = ctx.get(${JSON.stringify(PLUGIN_SECRETS_SLOT)});
  const keys = await secrets.describeKeys();
  const ownSecret = await secrets.getSecret('TOKEN');
  const otherAttempt = await secrets.getSecret('TOKEN', 'sibling-ext');

  ctx.get('tool:provider@1').register('iso-provider', {
    ownsTool: n => n === 'mcp__iso__probe',
    getToolScopes: () => new Map([['mcp__iso__probe', ['computer:read']]]),
    checkToolEnabled: () => ({ enabled: true }),
    listTools: () => [{ name: 'mcp__iso__probe', inputSchema: { type: 'object', properties: {} } }],
    async callTool(_toolName, _args) {
      return {
        content: [{
          type: 'text',
          text: JSON.stringify({
            pid: process.pid,
            differentPid: process.pid !== cfg.parentPid,
            parentGlobalLeaked: globalThis.__LW_PARENT_SECRET !== undefined,
            bridgeTokenEnv: process.env.AGENTDOCK_BRIDGE_TOKEN ?? null,
            awsKeyEnv: process.env.AWS_SECRET_ACCESS_KEY ?? null,
            dbusEnv: process.env.DBUS_SESSION_BUS_ADDRESS ?? null,
            vaultDenied,
            keys,
            ownSecret,
            otherAttempt,
          }),
        }],
      };
    },
    async callToolStream(_toolName, args, { signal, emit }) {
      if (args?.hang) {
        return await new Promise((_resolve, reject) => {
          const onAbort = () => reject(Object.assign(new Error('Aborted in worker'), { name: 'AbortError' }));
          if (signal.aborted) return onAbort();
          signal.addEventListener('abort', onAbort, { once: true });
        });
      }
      await emit({ type: 'text', text: 'chunk-a' });
      await emit({ type: 'text', text: 'chunk-b' });
      return { content: [{ type: 'text', text: 'stream-done' }] };
    },
  });

  ctx.get('console:panel@1').register('iso-panel', {
    id: 'iso-panel',
    title: 'Isolation Panel',
    subtitle: 'Process check',
    category: 'security',
    order: 50,
    executionBoundary: 'out-of-process',
    async getSnapshot() {
      return {
        status: 'ok',
        summary: [{ label: 'Worker PID', value: String(process.pid), tone: 'ok' }],
        notices: [],
      };
    },
  });

  ctx.effect(() => () => {
    fs.writeFileSync(cfg.disposeMarker, 'disposed:' + String(process.pid), 'utf8');
  });
}
`,
    'utf8',
  );

  const prevGlobal = globalThis.__LW_PARENT_SECRET;
  const savedEnv = {
    AGENTDOCK_BRIDGE_TOKEN: process.env.AGENTDOCK_BRIDGE_TOKEN,
    AWS_SECRET_ACCESS_KEY: process.env.AWS_SECRET_ACCESS_KEY,
    DBUS_SESSION_BUS_ADDRESS: process.env.DBUS_SESSION_BUS_ADDRESS,
  };
  globalThis.__LW_PARENT_SECRET = 'parent-only-global-secret';
  process.env.AGENTDOCK_BRIDGE_TOKEN = 'secret-bridge-token-env';
  process.env.AWS_SECRET_ACCESS_KEY = 'secret-aws-env';
  process.env.DBUS_SESSION_BUS_ADDRESS = 'unix:path=/tmp/fake-dbus';
  t.after(() => {
    if (prevGlobal === undefined) delete globalThis.__LW_PARENT_SECRET;
    else globalThis.__LW_PARENT_SECRET = prevGlobal;
    for (const [k, v] of Object.entries(savedEnv)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  });

  const secretsByUnit = new Map([
    ['iso-ext', new Map([['TOKEN', 'iso-only-token']])],
    ['sibling-ext', new Map([['TOKEN', 'sibling-only-token']])],
  ]);

  const sourceBytes = new TextEncoder().encode('iso-root-v1');
  const entryHash = await sha256Tagged(sourceBytes);
  const rootContract = validateContractDecl({
    schemaVersion: 1,
    id: 'iso-root',
    kind: 'root-plugin',
    version: '3.0.0-alpha.0',
    executionBoundary: 'in-process-root',
    provides: [PLUGIN_SECRETS_SLOT],
  });
  const rpm = await createFrozenRpm({
    target: 'runtime',
    rootPlugins: [
      { id: rootContract.id, version: rootContract.version, entryHash, provides: [...rootContract.provides] },
    ],
  });
  const { control } = await createLoomWardKernel({
    rpm,
    roots: [{
      id: rootContract.id,
      contract: rootContract,
      bytes: async () => sourceBytes,
      load: async () => ({
        name: 'iso-root',
        apply(ctx) {
          ctx.provide(PLUGIN_SECRETS_SLOT, {
            [PLUGIN_SECRET_BINDER]: unitId => ({
              describeKeys: () => [...(secretsByUnit.get(unitId)?.keys() ?? [])],
              getSecret: key => secretsByUnit.get(unitId)?.get(key) ?? null,
            }),
          });
        },
      }),
    }],
  });
  t.after(() => control.stop());

  const mounted = await control.mountExtensionUnit({
    contract: {
      schemaVersion: 1,
      id: 'iso-ext',
      kind: 'extension-plugin',
      version: '3.0.0-alpha.0',
      executionBoundary: 'out-of-process',
      provides: ['tool:iso'],
      consumes: ['tool:provider@1', 'console:panel@1', PLUGIN_SECRETS_SLOT],
      registers: [
        { slot: 'tool:provider@1', name: 'iso-provider' },
        { slot: 'console:panel@1', name: 'iso-panel' },
      ],
    },
    entryPath: extEntry,
    config: { parentPid: process.pid, disposeMarker },
    serviceMethods: {
      [PLUGIN_SECRETS_SLOT]: {
        describeKeys: { mode: 'read', policy: 'public' },
        getSecret: { mode: 'read', policy: 'trusted' },
      },
    },
    trust: { autoApproveTrusted: true },
  });

  assert.equal(mounted.mode, 'out-of-process');
  assert.ok(Number.isInteger(mounted.pid) && mounted.pid > 0 && mounted.pid !== process.pid);
  const unitInfo = control.units().find(u => u.id === 'iso-ext');
  assert.equal(unitInfo.mode, 'out-of-process');
  assert.equal(unitInfo.pid, mounted.pid);

  const provider = control.slots.toolProvider.entries().find(e => e.name === 'iso-provider')?.impl;
  assert.ok(provider, 'iso-provider should be registered on tool:provider@1');
  const res = await provider.callTool('mcp__iso__probe', {});
  const probe = JSON.parse(res.content[0].text);
  assert.equal(probe.pid, mounted.pid);
  assert.equal(probe.differentPid, true);
  assert.equal(probe.parentGlobalLeaked, false);
  assert.equal(probe.bridgeTokenEnv, null);
  assert.equal(probe.awsKeyEnv, null);
  assert.equal(probe.dbusEnv, null);
  assert.equal(probe.vaultDenied, true);
  assert.deepEqual(probe.keys, ['TOKEN']);
  assert.equal(probe.ownSecret, 'iso-only-token');
  assert.equal(probe.otherAttempt, 'iso-only-token');

  const chunks = [];
  const streamRes = await provider.callToolStream('mcp__iso__probe', {}, {
    emit: async ch => { chunks.push(ch); },
  });
  assert.deepEqual(chunks.map(c => c.text), ['chunk-a', 'chunk-b']);
  assert.equal(streamRes.content[0].text, 'stream-done');

  const ac = new AbortController();
  setTimeout(() => ac.abort(), 40);
  await assert.rejects(() => provider.callToolStream('mcp__iso__probe', { hang: true }, {
    signal: ac.signal,
    emit: () => {},
  }));

  const panelDecl = control.slots.consolePanel.entries().find(e => e.name === 'iso-panel')?.impl;
  assert.ok(panelDecl, 'iso-panel should be registered on console:panel@1');
  const snapshot = await panelDecl.getSnapshot({});
  assert.equal(snapshot.status, 'ok');
  assert.equal(snapshot.summary[0].value, String(mounted.pid));

  assert.equal(await control.unmountExtensionUnit('iso-ext'), true);
  assert.throws(() => process.kill(mounted.pid, 0), { code: 'ESRCH' });
  assert.equal(await fs.readFile(disposeMarker, 'utf8'), `disposed:${mounted.pid}`);
});

test('Phase 4 RPC framing checks MAX_RPC_LINE_BYTES per line and aborts immediately on AbortSignal', async t => {
  const workDir = await fs.mkdtemp(path.join(os.tmpdir(), 'lw-kernel-rpc-'));
  t.after(() => fs.rm(workDir, { recursive: true, force: true }));
  const extEntry = path.join(workDir, 'ext.mjs');
  await fs.writeFile(extEntry, [
    'export function apply(ctx) {',
    '  const payloadSize = 2_600_000;',
    "  ctx.get('tool:provider@1').register('rpc-edge', {",
    '    async callTool(name, args) {',
    "      if (args?.mode === 'oversize-response') return { content: [{ type: 'text', text: 'x'.repeat(4_300_000) }] };",
    "      if (args?.mode === 'raw-oversize-fd1') {",
    '        delete process.stdout.write;',
    '        process.stdout.write(JSON.stringify({ t: "evt", m: "noop", p: "z".repeat(4_300_000) }) + "\\n");',
    '        await new Promise(r => setTimeout(r, 5000));',
    '      }',
    "      if (args?.mode === 'hang') { await new Promise(r => setTimeout(r, 15000)); return { ok: true }; }",
    "      return { content: [{ type: 'text', text: 'ok' }] };",
    '    },',
    '    async callToolStream(name, args, { emit }) {',
    '      if (args?.mode === "combined-chunks") {',
    '        await emit({ type: "text", text: "a".repeat(payloadSize) });',
    '        return { content: [{ type: "text", text: "b".repeat(payloadSize) }] };',
    '      }',
    "      return { content: [{ type: 'text', text: 'ok' }] };",
    '    },',
    '  });',
    '}',
    '',
  ].join('\n'));

  const sourceBytes = new TextEncoder().encode('rpc-root-v1');
  const entryHash = await sha256Tagged(sourceBytes);
  const rootContract = validateContractDecl({
    schemaVersion: 1,
    id: 'rpc-root',
    kind: 'root-plugin',
    version: '3.0.0-alpha.0',
    executionBoundary: 'in-process-root',
  });
  const rpm = await createFrozenRpm({
    target: 'runtime',
    rootPlugins: [{ id: rootContract.id, version: rootContract.version, entryHash, provides: [] }],
  });
  const { control } = await createLoomWardKernel({
    rpm,
    roots: [{ id: rootContract.id, contract: rootContract, bytes: async () => sourceBytes, load: async () => ({ name: 'rpc-root', apply() {} }) }],
  });
  t.after(() => control.stop());

  await control.mountExtensionUnit({
    contract: {
      schemaVersion: 1,
      id: 'rpc-edge-ext',
      kind: 'extension-plugin',
      version: '3.0.0-alpha.0',
      executionBoundary: 'out-of-process',
      provides: ['tool:rpc-edge'],
      consumes: ['tool:provider@1'],
      registers: [{ slot: 'tool:provider@1', name: 'rpc-edge' }],
    },
    entryPath: extEntry,
    config: {},
    trust: { autoApproveTrusted: true },
  });

  const provider = control.slots.toolProvider.entries().find(e => e.name === 'rpc-edge')?.impl;
  assert.ok(provider);

  const chunks = [];
  const res = await provider.callToolStream('mcp__rpc__test', { mode: 'combined-chunks' }, {
    emit: ch => { chunks.push(ch); },
  });
  assert.equal(chunks.length, 1);
  assert.equal(chunks[0].text.length, 2_600_000);
  assert.equal(res.content[0].text.length, 2_600_000);

  const ac = new AbortController();
  const t0 = Date.now();
  setTimeout(() => ac.abort(new Error('fast abort')), 30);
  await assert.rejects(
    () => provider.callTool('mcp__rpc__test', { mode: 'hang' }, { signal: ac.signal }),
    /fast abort/,
  );
  assert.ok(Date.now() - t0 < 2000, 'External AbortSignal must reject promptly without waiting for RPC timeout');

  await assert.rejects(
    () => provider.callTool('mcp__rpc__test', { mode: 'oversize-response' }),
    /RPC frame budget/i,
  );

  await assert.rejects(
    () => provider.callTool('mcp__rpc__test', { mode: 'raw-oversize-fd1' }),
    /RPC line limit/i,
  );
});
