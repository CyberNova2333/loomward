// SPDX-License-Identifier: AGPL-3.0-only
// This file is part of LoomWard (织盾) and is licensed under GNU AGPLv3 with Additional Terms (see LICENSE and LICENSE-ADDITIONAL_TERMS-zh-CN.md; ref: LICENSE-ADDITIONAL_TERMS-en.md).
import fsSync from 'node:fs';
import fs from 'node:fs/promises';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  PLUGIN_SECRETS_ADMIN_SERVICE,
  getExtensionSpecsForComponents,
  resolveProfileClosure,
} from '@loomward/shared';
import {
  buildWorkspaceRpm,
  createLoomWardKernel,
  loadComponentsManifest,
  loadWorkspaceRootRefs,
  verifyWorkspaceRpm,
} from '@loomward/kernel';

const MAX_RPM_FILE_BYTES = 2 * 1024 * 1024;
const MAX_EXTENSION_CFG_BYTES = 256 * 1024;

function validateTriStateFlag(value, name) {
  if (value !== 'auto' && typeof value !== 'boolean') {
    throw new TypeError(`${name} must be true, false, or "auto".`);
  }
}

function hasInMemoryTestStub(id, cfg) {
  if (!cfg || typeof cfg !== 'object') return false;
  switch (id) {
    case 'mcp-hub':
      return cfg.hub != null;
    case 'antileak':
      return cfg.runner != null;
    case 'decisions':
      return cfg.client != null;
    case 'external-adapters':
      return typeof cfg.cloudforge?.getAccessToken === 'function'
        || typeof cfg.modelbridge?.getApiKey === 'function';
    default:
      return false;
  }
}

async function existsAsRegularFile(filePath) {
  try {
    const st = await fs.lstat(filePath);
    return !st.isSymbolicLink() && st.isFile();
  } catch {
    return false;
  }
}

async function hasAntileakStateFiles(stateDir) {
  if (typeof stateDir !== 'string' || !stateDir.trim()) return false;
  const dir = path.join(path.resolve(stateDir), 'antileak');
  for (const name of ['policy.json', 'private-repos.json']) {
    try {
      await fs.lstat(path.join(dir, name));
      return true;
    } catch (err) {
      if (err?.code && err.code !== 'ENOENT' && err.code !== 'ENOTDIR') {
        // Non-ENOENT errors (e.g. permission/loop) still trigger mounting so anti-leak fails closed.
        return true;
      }
    }
  }
  return false;
}

async function readOptionalExtensionConfig(stateDir, relPath) {
  if (typeof stateDir !== 'string' || !stateDir.trim()) {
    return { present: false, filePath: null, config: null, error: null };
  }
  const filePath = path.join(path.resolve(stateDir), relPath);
  const flags = fsSync.constants.O_RDONLY | (fsSync.constants.O_NOFOLLOW || 0) | (fsSync.constants.O_NONBLOCK || 0);
  let handle;
  try {
    handle = await fs.open(filePath, flags);
    const stat = await handle.stat();
    if (!stat.isFile() || stat.nlink !== 1 || stat.size > MAX_EXTENSION_CFG_BYTES) {
      return { present: true, filePath, config: null, error: new Error(`Invalid extension config file: ${relPath}`) };
    }
    const raw = await handle.readFile('utf8');
    if (!raw.trim()) {
      return { present: true, filePath, config: {}, error: null };
    }
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return { present: true, filePath, config: null, error: new Error(`Extension config must be a JSON object: ${relPath}`) };
    }
    return { present: true, filePath, config: parsed, error: null };
  } catch (err) {
    if (err?.code === 'ENOENT' || err?.code === 'ENOTDIR') {
      return { present: false, filePath, config: null, error: null };
    }
    return { present: true, filePath, config: null, error: err };
  } finally {
    if (handle) await handle.close().catch(() => {});
  }
}

async function loadOrBuildFrozenRpm(resolvedRoot, explicitRpm, requireFrozenRpm, selector = {}) {
  if (explicitRpm) return explicitRpm;
  const frozenFile = path.join(resolvedRoot, 'rpm.json');
  let handle;
  try {
    handle = await fs.open(frozenFile, fsSync.constants.O_RDONLY | (fsSync.constants.O_NOFOLLOW || 0) | (fsSync.constants.O_NONBLOCK || 0));
    const stat = await handle.stat();
    if (!stat.isFile() || stat.nlink !== 1 || stat.size > MAX_RPM_FILE_BYTES) {
      throw new Error('Frozen RPM manifest must be a regular single-link file within the size limit.');
    }
    const buf = Buffer.allocUnsafe(MAX_RPM_FILE_BYTES + 1);
    let total = 0;
    while (total < buf.length) {
      const { bytesRead } = await handle.read(buf, total, buf.length - total, total);
      if (bytesRead === 0) break;
      total += bytesRead;
    }
    if (total > MAX_RPM_FILE_BYTES) {
      throw new Error('Frozen RPM manifest exceeds the maximum allowed size.');
    }
    const parsed = JSON.parse(buf.subarray(0, total).toString('utf8'));
    await verifyWorkspaceRpm(resolvedRoot, parsed, selector);
    return parsed;
  } catch (error) {
    if (!requireFrozenRpm && error?.code === 'ENOENT') {
      const built = await buildWorkspaceRpm(resolvedRoot, {
        ...selector,
        onlyPresent: !(selector.profile || selector.rootIds || selector.componentIds),
      });
      return built.rpm;
    }
    throw error;
  } finally {
    if (handle) await handle.close().catch(() => {});
  }
}

export async function startLoomWardDaemon({
  rootDir = path.resolve(import.meta.dirname, '../../..'),
  rpm = null,
  requireFrozenRpm = false,
  profile = null,
  rootIds = null,
  componentIds = null,
  stateDir = null,
  origin = 'http://127.0.0.1',
  allowExec = undefined,
  allowOutbound = undefined,
  workspaceRoots,
  sandboxConfig = null,
  sandboxRuntime = null,
  approvals = null,
  receipts = null,
  controlReceipts = null,
  secretLoader = null,
  pluginSecretsBackend = null,
  relay = null,
  record = () => {},
  status = () => {},
  enableMcpHub = undefined,
  mcpHub = null,
  mcpHubBlockedOrigins = [],
  enableAntileak = 'auto',
  antileakConfig = null,
  enableDecisions = 'auto',
  decisionsConfig = null,
  enableAdapters = 'auto',
  adaptersConfig = null,
  mandatoryInspectors = null,
  consoleConfig = null,
  inProcessExtensionsForTest = false,
  timeoutMs,
} = {}) {
  validateTriStateFlag(enableAntileak, 'enableAntileak');
  validateTriStateFlag(enableDecisions, 'enableDecisions');
  validateTriStateFlag(enableAdapters, 'enableAdapters');
  if (enableMcpHub !== undefined && typeof enableMcpHub !== 'boolean') {
    throw new TypeError('enableMcpHub must be a boolean when provided.');
  }

  const resolvedRoot = path.resolve(rootDir);
  const manifest = await loadComponentsManifest(resolvedRoot);
  const profileClosure = (profile !== null && profile !== undefined) || Array.isArray(componentIds)
    ? (() => {
        if (!manifest) throw new Error('Profile or componentIds selection requires components.manifest.json.');
        return resolveProfileClosure(manifest, { profile, componentIds });
      })()
    : null;

  const rpmSelector = {
    ...(manifest ? { manifest } : {}),
    ...(profile !== null && profile !== undefined ? { profile } : {}),
    ...(Array.isArray(rootIds) ? { rootIds } : {}),
    ...(Array.isArray(componentIds) ? { componentIds } : {}),
  };
  const frozenRpm = await loadOrBuildFrozenRpm(resolvedRoot, rpm, requireFrozenRpm, rpmSelector);
  const activeRootIds = new Set(frozenRpm.rootPlugins.map(entry => entry.id));

  // Enforce composable != insecure downgrade: configuring a capability without its provider component fails closed.
  if (relay?.origin && relay?.bridgeToken && !activeRootIds.has('cloud-relay')) {
    throw new Error("Cloudflare relay ingress requires the 'cloud-relay' component in the active RPM/profile.");
  }
  const wantsExecutionBackend = Boolean(
    sandboxConfig?.sandbox?.enabled === true
    || sandboxConfig?.executionMode === 'native'
    || sandboxRuntime,
  );
  if (wantsExecutionBackend && !activeRootIds.has('sandbox') && !sandboxRuntime) {
    throw new Error("Execution backend configuration requires the 'sandbox' component in the active RPM/profile.");
  }
  const wantsConsole = Boolean(
    consoleConfig && typeof consoleConfig === 'object' && Object.keys(consoleConfig).length > 0 && consoleConfig.enabled !== false,
  );
  if (wantsConsole && !activeRootIds.has('console')) {
    throw new Error("Console configuration requires the 'console' component in the active RPM/profile.");
  }

  const effectiveMandatoryInspectors = new Set(
    Array.isArray(mandatoryInspectors)
      ? mandatoryInspectors
      : (profileClosure ? profileClosure.mandatoryInspectors : []),
  );
  const unavailableMandatoryInspectors = new Set();
  const componentStates = new Map();

  if (manifest) {
    for (const comp of manifest.components) {
      const isRootMounted = comp.kind === 'root-plugin' && activeRootIds.has(comp.id);
      const isLib = comp.kind === 'library' && (!profileClosure || profileClosure.componentIds.includes(comp.id));
      componentStates.set(comp.id, {
        id: comp.id,
        layer: comp.layer,
        kind: comp.kind,
        mandatory: comp.mandatory,
        inspectMandatory: effectiveMandatoryInspectors.has(comp.id),
        mounted: isLib || isRootMounted,
        status: (isLib || isRootMounted) ? 'active' : 'disabled',
        error: null,
      });
    }
  }

  let kernelControl = null;
  function getKernelSummary() {
    if (!kernelControl) return null;
    const extensionTools = [];
    const seen = new Set();
    for (const { name, impl } of kernelControl.slots.toolProvider.entries()) {
      if (name === 'sandbox-docker' || name === 'mcp-hub') continue;
      // Read only tools already discovered by the provider. Monitoring never triggers
      // new discovery, remote requests or plugin-supplied descriptions.
      try {
        if (typeof impl.getSummaryCounts === 'function') {
          const summary = impl.getSummaryCounts(seen);
          extensionTools.push({ provider: name, count: summary?.count ?? null });
          continue;
        }
        const scopes = impl.getToolScopes?.();
        if (!(scopes instanceof Map)) continue;
        let count = 0;
        for (const tool of scopes.keys()) {
          if (typeof tool !== 'string' || !tool.startsWith('mcp__') || seen.has(tool)) continue;
          if (impl.ownsTool && !impl.ownsTool(tool)) continue;
          if (impl.checkToolEnabled && !impl.checkToolEnabled(tool)?.enabled) continue;
          seen.add(tool);
          count++;
        }
        extensionTools.push({ provider: name, count });
      } catch { extensionTools.push({ provider: name, count: null }); }
    }
    return {
      connected: true,
      profile: profile ?? null,
      roots: kernelControl.roots(),
      units: kernelControl.units(),
      components: [...componentStates.values()].map(item => ({ ...item })),
      unavailableMandatoryInspectors: [...unavailableMandatoryInspectors],
      extensionTools,
      pendingTrustDecisions: [],
    };
  }

  const effectiveConsoleConfig = consoleConfig
    ? {
        stateDir,
        runtimeRoot: resolvedRoot,
        getKernelSummary,
        getPluginSecretsAdmin: () => (kernelControl ? kernelControl.getService(PLUGIN_SECRETS_ADMIN_SERVICE) : null),
        ...consoleConfig,
      }
    : {};

  const allRootConfigs = {
    sandbox: {
      runtime: sandboxRuntime,
      sandboxConfig,
      stateDir,
      ...(allowExec !== undefined ? { allowExec } : {}),
      ...(allowOutbound !== undefined ? { allowOutbound } : {}),
      workspaceRoots,
    },
    host: {
      stateDir,
      workspaceRoots,
      origin: origin || relay?.origin || 'http://127.0.0.1',
      approvals,
      receipts,
      controlReceipts,
      secretLoader,
      ...(pluginSecretsBackend ? { pluginSecretsBackend } : {}),
      relay: activeRootIds.has('cloud-relay') ? relay : null,
      record,
      status,
      mandatoryInspectorCheck: () => {
        if (unavailableMandatoryInspectors.size === 0) return null;
        const missing = [...unavailableMandatoryInspectors].sort().join(', ');
        return {
          blocked: true,
          code: 'MANDATORY_INSPECTOR_UNAVAILABLE',
          rule: 'mandatory-inspector',
          reason: `Mandatory content inspector unavailable (${missing}); non-exempt tool calls are fail-closed.`,
        };
      },
    },
    'cloud-relay': {},
    console: effectiveConsoleConfig,
  };
  const activeConfigs = Object.fromEntries(
    Object.entries(allRootConfigs).filter(([id]) => activeRootIds.has(id)),
  );

  const roots = await loadWorkspaceRootRefs(resolvedRoot, {
    rpm: frozenRpm,
    manifest,
    configs: activeConfigs,
  });

  const { control } = await createLoomWardKernel({
    rpm: frozenRpm,
    roots,
    ...(requireFrozenRpm ? { expectedTarget: 'runtime' } : {}),
    ...(timeoutMs !== undefined ? { timeoutMs } : {}),
  });
  kernelControl = control;

  let dispatch;
  let localIngress;
  let relayIngress;

  const fallbackExtSpecs = new Map([
    ['mcp-hub', { id: 'mcp-hub', contractPath: 'plugins/mcp-hub/src/contract.mjs', entryPath: 'plugins/mcp-hub/src/index.mjs' }],
    ['antileak', { id: 'antileak', contractPath: 'plugins/antileak/src/contract.mjs', entryPath: 'plugins/antileak/src/index.mjs' }],
    ['decisions', { id: 'decisions', contractPath: 'plugins/decisions/src/contract.mjs', entryPath: 'plugins/decisions/src/index.mjs' }],
    ['external-adapters', { id: 'external-adapters', contractPath: 'plugins/adapters/src/contract.mjs', entryPath: 'plugins/adapters/src/index.mjs' }],
  ]);
  const extSpecMap = manifest
    ? new Map(getExtensionSpecsForComponents(manifest).map(s => [s.id, s]))
    : fallbackExtSpecs;

  async function mountDiscoveredExtension(id, { shouldMount, mandatory, buildConfig }) {
    const spec = extSpecMap.get(id) ?? fallbackExtSpecs.get(id);
    if (!shouldMount) {
      if (mandatory) {
        unavailableMandatoryInspectors.add(id);
        const prev = componentStates.get(id) ?? { id, layer: 'extension', kind: 'extension-plugin', mandatory: false };
        componentStates.set(id, {
          ...prev,
          inspectMandatory: true,
          mounted: false,
          status: 'unavailable-fail-closed',
          error: 'Mandatory inspector disabled or excluded.',
        });
      }
      return;
    }

    const contractPath = path.join(resolvedRoot, spec.contractPath);
    const entryPath = path.join(resolvedRoot, spec.entryPath);
    try {
      const [hasContract, hasEntry] = await Promise.all([
        existsAsRegularFile(contractPath),
        existsAsRegularFile(entryPath),
      ]);
      if (!hasContract || !hasEntry) {
        throw new Error(`Extension "${id}" artifacts missing under ${resolvedRoot}.`);
      }
      const cfg = await buildConfig();
      const useInProcess = Boolean(inProcessExtensionsForTest) || hasInMemoryTestStub(id, cfg);
      const { contract } = await import(pathToFileURL(contractPath).href);
      const mounted = await control.mountExtensionUnit({
        contract,
        ...(useInProcess
          ? {
              inProcessForTest: true,
              load: () => import(pathToFileURL(entryPath).href),
            }
          : {
              entryPath,
              onWorkerExit: info => {
                if (info?.intentional) return;
                if (mandatory) {
                  unavailableMandatoryInspectors.add(id);
                }
                const prev = componentStates.get(id) ?? {
                  id,
                  layer: 'extension',
                  kind: 'extension-plugin',
                  mandatory: false,
                };
                componentStates.set(id, {
                  ...prev,
                  inspectMandatory: mandatory,
                  mounted: false,
                  pid: info?.pid ?? prev.pid ?? null,
                  mode: 'out-of-process',
                  status: mandatory ? 'unavailable-fail-closed' : 'crashed',
                  error: info?.signal
                    ? `Extension worker exited with signal ${info.signal}.`
                    : `Extension worker exited unexpectedly (${info?.code ?? 'unknown'}).`,
                });
                try {
                  record('extension_worker_exited', {
                    componentId: id,
                    mandatory,
                    code: info?.code ?? null,
                    signal: info?.signal ?? null,
                  });
                } catch {}
              },
            }),
        config: cfg,
        trust: {
          signed: true,
          trustLevel: 'official',
          autoApproveTrusted: true,
        },
      });
      const prev = componentStates.get(id) ?? { id, layer: 'extension', kind: 'extension-plugin', mandatory: false };
      componentStates.set(id, {
        ...prev,
        inspectMandatory: mandatory,
        mounted: true,
        mode: mounted?.mode ?? (useInProcess ? 'in-process-test' : 'out-of-process'),
        pid: mounted?.pid ?? null,
        status: 'active',
        error: null,
      });
    } catch (error) {
      if (mandatory) {
        unavailableMandatoryInspectors.add(id);
        const prev = componentStates.get(id) ?? { id, layer: 'extension', kind: 'extension-plugin', mandatory: false };
        componentStates.set(id, {
          ...prev,
          inspectMandatory: true,
          mounted: false,
          status: 'unavailable-fail-closed',
          error: error?.message || String(error),
        });
        return;
      }
      throw error;
    }
  }

  try {
    const consoleSvc = activeRootIds.has('console') ? control.getService('console:loopback') : null;
    const consolePort = consoleSvc?.port || effectiveConsoleConfig?.consolePort || effectiveConsoleConfig?.port || 18797;
    const effectiveBlockedOrigins = [
      ...new Set([
        origin,
        relay?.origin,
        consoleSvc?.url,
        `http://127.0.0.1:${consolePort}`,
        `http://localhost:${consolePort}`,
        `http://[::1]:${consolePort}`,
        ...(Array.isArray(mcpHubBlockedOrigins) ? mcpHubBlockedOrigins : []),
      ].filter(Boolean)),
    ];

    const resolvedEnableMcpHub = enableMcpHub !== undefined
      ? enableMcpHub
      : (profileClosure ? profileClosure.componentIds.includes('mcp-hub') : true);
    const hasMcpHubFiles = await existsAsRegularFile(path.join(resolvedRoot, 'plugins/mcp-hub/src/index.mjs'));
    await mountDiscoveredExtension('mcp-hub', {
      shouldMount: Boolean(resolvedEnableMcpHub && (mcpHub || stateDir) && (enableMcpHub === true || hasMcpHubFiles)),
      mandatory: effectiveMandatoryInspectors.has('mcp-hub'),
      buildConfig: () => ({
        hub: mcpHub,
        stateDir,
        workspaceRoots,
        blockedOrigins: effectiveBlockedOrigins,
      }),
    });

    const antileakMandatory = effectiveMandatoryInspectors.has('antileak');
    const antileakProfileAllowed = !profileClosure || profileClosure.componentIds.includes('antileak') || antileakMandatory;
    const shouldMountAntileak = enableAntileak === true
      || (enableAntileak === 'auto' && antileakProfileAllowed && (
        antileakMandatory || (Boolean(stateDir) && await hasAntileakStateFiles(stateDir))
      ));
    await mountDiscoveredExtension('antileak', {
      shouldMount: shouldMountAntileak,
      mandatory: antileakMandatory,
      buildConfig: () => ({
        stateDir,
        ...(antileakConfig && typeof antileakConfig === 'object' ? antileakConfig : {}),
      }),
    });

    const decisionsMandatory = effectiveMandatoryInspectors.has('decisions');
    const decisionsProfileAllowed = !profileClosure || profileClosure.componentIds.includes('decisions') || decisionsMandatory;
    const decisionsFile = await readOptionalExtensionConfig(stateDir, 'decisions/config.json');
    const hasDecisionsExplicit = Boolean(
      decisionsConfig && typeof decisionsConfig === 'object'
      && (decisionsConfig.client || decisionsConfig.configPath || decisionsConfig.baseUrl),
    );
    const shouldMountDecisions = enableDecisions === true
      || (enableDecisions === 'auto' && decisionsProfileAllowed && (hasDecisionsExplicit || decisionsFile.present));
    await mountDiscoveredExtension('decisions', {
      shouldMount: shouldMountDecisions,
      mandatory: decisionsMandatory,
      buildConfig: () => {
        if (decisionsFile.error) throw decisionsFile.error;
        const fileCfg = decisionsFile.config ?? {};
        const userCfg = decisionsConfig && typeof decisionsConfig === 'object' ? decisionsConfig : {};
        return {
          ...(decisionsFile.present ? {
            configPath: decisionsFile.filePath,
            spawnService: fileCfg.baseUrl ? false : (fileCfg.spawnService ?? true),
          } : {}),
          ...fileCfg,
          ...userCfg,
        };
      },
    });

    const adaptersMandatory = effectiveMandatoryInspectors.has('external-adapters') || effectiveMandatoryInspectors.has('adapters');
    const adaptersProfileAllowed = !profileClosure || profileClosure.componentIds.includes('external-adapters') || adaptersMandatory;
    const adaptersFile = await readOptionalExtensionConfig(stateDir, 'adapters/config.json');
    const hasAdaptersExplicit = Boolean(
      adaptersConfig && typeof adaptersConfig === 'object'
      && (adaptersConfig.cloudforge?.origin || adaptersConfig.modelbridge?.origin),
    );
    const shouldMountAdapters = enableAdapters === true
      || (enableAdapters === 'auto' && adaptersProfileAllowed && (hasAdaptersExplicit || adaptersFile.present));
    await mountDiscoveredExtension('external-adapters', {
      shouldMount: shouldMountAdapters,
      mandatory: adaptersMandatory,
      buildConfig: () => {
        if (adaptersFile.error) throw adaptersFile.error;
        return {
          ...(adaptersFile.config ?? {}),
          ...(adaptersConfig && typeof adaptersConfig === 'object' ? adaptersConfig : {}),
        };
      },
    });

    dispatch = control.getService('host:dispatch');
    const platform = control.getService('host:platform');
    localIngress = platform?.ingresses?.local ?? null;
    relayIngress = platform?.ingresses?.relay ?? null;

    await dispatch.ready();
    if (localIngress) await localIngress.start();
    if (relayIngress && relay?.autoStart !== false) await relayIngress.start();
  } catch (error) {
    await control.stop().catch(() => {});
    throw error;
  }

  return Object.freeze({
    control,
    profile: profile ?? null,
    getKernelSummary,
    getComponentHealth: () => [...componentStates.values()].map(item => ({ ...item })),
    unmountComponent: async unitId => {
      const removed = await control.unmountExtensionUnit(unitId);
      const isMandatory = effectiveMandatoryInspectors.has(unitId)
        || (unitId === 'external-adapters' && effectiveMandatoryInspectors.has('adapters'));
      if (removed) {
        const prev = componentStates.get(unitId);
        if (isMandatory) {
          unavailableMandatoryInspectors.add(unitId);
        }
        if (prev) {
          componentStates.set(unitId, {
            ...prev,
            mounted: false,
            status: isMandatory ? 'unavailable-fail-closed' : 'unmounted',
            error: isMandatory ? `Mandatory component "${unitId}" was unmounted.` : null,
          });
        }
      }
      return removed;
    },
    dispatch,
    localIngress,
    relayIngress,
    stop: async () => {
      await Promise.allSettled([
        localIngress ? localIngress.stop() : Promise.resolve(),
        relayIngress ? relayIngress.stop() : Promise.resolve(),
      ]);
      await control.stop();
    },
  });
}
