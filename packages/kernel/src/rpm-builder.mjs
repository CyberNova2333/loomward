// SPDX-License-Identifier: AGPL-3.0-only
// This file is part of LoomWard (织盾) and is licensed under GNU AGPLv3 with Additional Terms (see LICENSE and LICENSE-ADDITIONAL_TERMS-zh-CN.md; ref: LICENSE-ADDITIONAL_TERMS-en.md).
import fsSync from 'node:fs';
import fs from 'node:fs/promises';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  REJECT_CODES,
  computeManifestHash,
  createFrozenRpm,
  getRootPluginSpecsForComponents,
  isRpmShape,
  resolveProfileClosure,
  sha256Tagged,
  validateComponentsManifest,
  validateContractDecl,
} from '@loomward/shared';
import { StartupRejectedError } from './boot.mjs';

const MAX_MANIFEST_BYTES = 1024 * 1024;

export const DEFAULT_ROOT_PLUGIN_SPECS = Object.freeze([
  Object.freeze({
    id: 'cloud-relay',
    contractPath: 'packages/cloud-relay/src/contract.mjs',
    entryPath: 'packages/cloud-relay/src/index.mjs',
  }),
  Object.freeze({
    id: 'sandbox',
    contractPath: 'packages/sandbox/src/contract.mjs',
    entryPath: 'packages/sandbox/src/index.mjs',
  }),
  Object.freeze({
    id: 'host',
    contractPath: 'packages/host/src/contract.mjs',
    entryPath: 'packages/host/src/index.mjs',
  }),
  Object.freeze({
    id: 'console',
    contractPath: 'packages/console/src/contract.mjs',
    entryPath: 'packages/console/src/index.mjs',
  }),
]);

async function readRegularFileLimited(filePath, maxBytes = MAX_MANIFEST_BYTES) {
  const flags = fsSync.constants.O_RDONLY | (fsSync.constants.O_NOFOLLOW || 0) | (fsSync.constants.O_NONBLOCK || 0);
  const handle = await fs.open(filePath, flags);
  try {
    const stat = await handle.stat();
    if (!stat.isFile() || stat.nlink !== 1 || stat.size > maxBytes) {
      throw new StartupRejectedError(REJECT_CODES.GUARD_INDETERMINATE, 'manifest', 'Invalid components manifest file.');
    }
    const buf = Buffer.allocUnsafe(Math.min(maxBytes, stat.size) + 1);
    let total = 0;
    while (total < buf.length) {
      const { bytesRead } = await handle.read(buf, total, buf.length - total, total);
      if (bytesRead === 0) break;
      total += bytesRead;
    }
    if (total > maxBytes) {
      throw new StartupRejectedError(REJECT_CODES.GUARD_INDETERMINATE, 'manifest', 'Components manifest exceeds size limit.');
    }
    return buf.subarray(0, total).toString('utf8');
  } finally {
    await handle.close().catch(() => {});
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

export async function loadComponentsManifest(rootDir) {
  const manifestFile = path.join(path.resolve(rootDir), 'components.manifest.json');
  let text;
  try {
    text = await readRegularFileLimited(manifestFile);
  } catch (error) {
    if (error?.code === 'ENOENT') return null;
    if (error instanceof StartupRejectedError) throw error;
    throw new StartupRejectedError(REJECT_CODES.GUARD_INDETERMINATE, 'manifest', error?.message || 'Unable to read components.manifest.json.');
  }
  try {
    return validateComponentsManifest(JSON.parse(text));
  } catch (error) {
    throw new StartupRejectedError(REJECT_CODES.GUARD_RPM_INVALID_SHAPE, 'manifest', error?.message || 'Invalid components.manifest.json.');
  }
}

export async function resolveRootPluginSpecs(
  rootDir,
  { manifest = null, profile = null, rootIds = null, componentIds = null, onlyPresent = false } = {},
) {
  const resolvedRoot = path.resolve(rootDir);
  const effectiveManifest = manifest ? validateComponentsManifest(manifest) : await loadComponentsManifest(resolvedRoot);

  let candidateSpecs;
  let mandatoryRootIds;
  if (!effectiveManifest) {
    if (profile !== null && profile !== undefined) {
      throw new StartupRejectedError(REJECT_CODES.GUARD_INDETERMINATE, 'manifest', 'Profile selection requires components.manifest.json.');
    }
    if (Array.isArray(componentIds)) {
      throw new StartupRejectedError(REJECT_CODES.GUARD_INDETERMINATE, 'manifest', 'Component selection requires components.manifest.json.');
    }
    mandatoryRootIds = ['host'];
    const fallbackMap = new Map(DEFAULT_ROOT_PLUGIN_SPECS.map(s => [s.id, s]));
    if (Array.isArray(rootIds)) {
      candidateSpecs = rootIds.map(id => {
        const spec = fallbackMap.get(id);
        if (!spec) throw new StartupRejectedError(REJECT_CODES.GUARD_ROOT_ENTRY_MISMATCH, String(id));
        return spec;
      });
    } else {
      candidateSpecs = [...DEFAULT_ROOT_PLUGIN_SPECS];
    }
  } else {
    const allRootSpecs = getRootPluginSpecsForComponents(effectiveManifest);
    const rootSpecMap = new Map(allRootSpecs.map(s => [s.id, s]));
    mandatoryRootIds = allRootSpecs.filter(s => s.mandatory).map(s => s.id);

    if (profile !== null && profile !== undefined || Array.isArray(componentIds)) {
      let closure;
      try {
        closure = resolveProfileClosure(effectiveManifest, { profile, componentIds });
      } catch (error) {
        throw new StartupRejectedError(REJECT_CODES.GUARD_ROOT_ENTRY_MISMATCH, String(profile || 'components'), error.message);
      }
      candidateSpecs = getRootPluginSpecsForComponents(effectiveManifest, closure.componentIds);
    } else if (Array.isArray(rootIds)) {
      const seen = new Set();
      candidateSpecs = [];
      for (const id of rootIds) {
        const spec = rootSpecMap.get(id);
        if (!spec) throw new StartupRejectedError(REJECT_CODES.GUARD_ROOT_ENTRY_MISMATCH, String(id), 'Unknown root plugin.');
        if (!seen.has(id)) {
          seen.add(id);
          candidateSpecs.push(spec);
        }
      }
    } else {
      candidateSpecs = [...allRootSpecs];
    }
  }

  let selected = candidateSpecs;
  if (onlyPresent) {
    const filtered = [];
    for (const spec of candidateSpecs) {
      const hasContract = await existsAsRegularFile(path.join(resolvedRoot, spec.contractPath));
      const hasEntry = await existsAsRegularFile(path.join(resolvedRoot, spec.entryPath));
      if (hasContract && hasEntry) filtered.push(spec);
    }
    selected = filtered;
  }

  const selectedIds = new Set(selected.map(s => s.id));
  for (const mandatoryId of mandatoryRootIds) {
    if (!selectedIds.has(mandatoryId)) {
      throw new StartupRejectedError(
        REJECT_CODES.GUARD_ROOT_ENTRY_MISMATCH,
        mandatoryId,
        `Mandatory root plugin "${mandatoryId}" is required.`,
      );
    }
  }

  return Object.freeze(selected);
}

export async function buildWorkspaceRpm(
  rootDir,
  { specs = null, manifest = null, profile = null, rootIds = null, componentIds = null, onlyPresent = false, target = 'runtime' } = {},
) {
  const resolvedRoot = path.resolve(rootDir);
  const effectiveSpecs = specs ?? await resolveRootPluginSpecs(resolvedRoot, {
    manifest,
    profile,
    rootIds,
    componentIds,
    onlyPresent,
  });
  const rootPlugins = [];
  const entries = [];

  for (const spec of effectiveSpecs) {
    const absContract = path.join(resolvedRoot, spec.contractPath);
    const absEntry = path.join(resolvedRoot, spec.entryPath);
    const contractMod = await import(pathToFileURL(absContract).href);
    const contract = validateContractDecl(contractMod.contract);
    if (contract.id !== spec.id || contract.kind !== 'root-plugin') {
      throw new StartupRejectedError(REJECT_CODES.GUARD_CONTRACT_MISMATCH, spec.id);
    }
    const bytes = await fs.readFile(absEntry);
    const entryHash = await sha256Tagged(bytes);
    rootPlugins.push({
      id: contract.id,
      version: contract.version,
      entryHash,
      provides: [...contract.provides],
    });
    entries.push({
      id: contract.id,
      contract,
      entryPath: spec.entryPath,
      absEntry,
      entryHash,
    });
  }

  const rpm = await createFrozenRpm({ target, rootPlugins });
  return { rpm, entries };
}

export async function verifyWorkspaceRpm(
  rootDir,
  rpm,
  { specs = null, manifest = null, profile = null, rootIds = null, componentIds = null } = {},
) {
  if (!isRpmShape(rpm)) {
    throw new StartupRejectedError(REJECT_CODES.GUARD_RPM_INVALID_SHAPE, 'rpm');
  }
  const expectedHash = await computeManifestHash(rpm);
  if (expectedHash !== rpm.manifestHash) {
    throw new StartupRejectedError(REJECT_CODES.GUARD_RPM_HASH_MISMATCH, 'rpm');
  }

  const resolvedRoot = path.resolve(rootDir);
  const explicitSubset = Boolean(specs || profile !== null && profile !== undefined || Array.isArray(rootIds) || Array.isArray(componentIds));
  let specMap;
  let mandatoryRootIds;

  if (explicitSubset) {
    const expectedSpecs = specs ?? await resolveRootPluginSpecs(resolvedRoot, { manifest, profile, rootIds, componentIds });
    specMap = new Map(expectedSpecs.map(spec => [spec.id, spec]));
    if (specMap.size !== rpm.rootPlugins.length) {
      throw new StartupRejectedError(REJECT_CODES.GUARD_ROOT_ENTRY_MISMATCH, 'rpm', 'Root plugin inventory size mismatch.');
    }
    mandatoryRootIds = expectedSpecs.filter(s => s.mandatory).map(s => s.id);
  } else {
    const effectiveManifest = manifest ? validateComponentsManifest(manifest) : await loadComponentsManifest(resolvedRoot);
    const allowedSpecs = effectiveManifest
      ? getRootPluginSpecsForComponents(effectiveManifest)
      : DEFAULT_ROOT_PLUGIN_SPECS;
    specMap = new Map(allowedSpecs.map(spec => [spec.id, spec]));
    mandatoryRootIds = effectiveManifest
      ? allowedSpecs.filter(s => s.mandatory).map(s => s.id)
      : ['host'];
  }

  const rpmIds = new Set(rpm.rootPlugins.map(entry => entry.id));
  for (const mandatoryId of mandatoryRootIds) {
    if (!rpmIds.has(mandatoryId)) {
      throw new StartupRejectedError(
        REJECT_CODES.GUARD_ROOT_ENTRY_MISMATCH,
        mandatoryId,
        `Mandatory root plugin "${mandatoryId}" missing from RPM.`,
      );
    }
  }

  for (const entry of rpm.rootPlugins) {
    const spec = specMap.get(entry.id);
    if (!spec) {
      throw new StartupRejectedError(REJECT_CODES.GUARD_ROOT_ENTRY_MISMATCH, entry.id);
    }
    const absContract = path.join(resolvedRoot, spec.contractPath);
    const absEntry = path.join(resolvedRoot, spec.entryPath);
    const contractMod = await import(pathToFileURL(absContract).href);
    const contract = validateContractDecl(contractMod.contract);
    const sameProvides = Array.isArray(entry.provides)
      && contract.provides.length === entry.provides.length
      && [...contract.provides].sort().every((val, idx) => val === [...entry.provides].sort()[idx]);
    if (
      contract.id !== entry.id
      || contract.version !== entry.version
      || contract.kind !== 'root-plugin'
      || !sameProvides
    ) {
      throw new StartupRejectedError(REJECT_CODES.GUARD_CONTRACT_MISMATCH, entry.id);
    }
    const actualHash = await sha256Tagged(await fs.readFile(absEntry));
    if (actualHash !== entry.entryHash) {
      throw new StartupRejectedError(REJECT_CODES.GUARD_ROOT_HASH_MISMATCH, entry.id);
    }
  }
  return true;
}

export async function loadWorkspaceRootRefs(
  rootDir,
  { specs = null, rpm = null, manifest = null, profile = null, rootIds = null, componentIds = null, configs = {} } = {},
) {
  const resolvedRoot = path.resolve(rootDir);
  let effectiveSpecs = specs;
  if (!effectiveSpecs) {
    if (rpm && Array.isArray(rpm.rootPlugins)) {
      effectiveSpecs = await resolveRootPluginSpecs(resolvedRoot, {
        manifest,
        rootIds: rpm.rootPlugins.map(entry => entry.id),
      });
    } else {
      effectiveSpecs = await resolveRootPluginSpecs(resolvedRoot, {
        manifest,
        profile,
        rootIds,
        componentIds,
      });
    }
  }

  const refs = [];
  for (const spec of effectiveSpecs) {
    const absContract = path.join(resolvedRoot, spec.contractPath);
    const absEntry = path.join(resolvedRoot, spec.entryPath);
    const contractMod = await import(pathToFileURL(absContract).href);
    const contract = validateContractDecl(contractMod.contract);
    refs.push({
      id: contract.id,
      contract,
      config: configs[contract.id],
      bytes: () => fs.readFile(absEntry),
      load: () => import(pathToFileURL(absEntry).href),
    });
  }
  return refs;
}
