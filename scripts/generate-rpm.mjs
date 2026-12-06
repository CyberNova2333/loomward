// SPDX-License-Identifier: AGPL-3.0-only
// This file is part of LoomWard (织盾) and is licensed under GNU AGPLv3 with Additional Terms (see LICENSE and LICENSE-ADDITIONAL_TERMS-zh-CN.md; ref: LICENSE-ADDITIONAL_TERMS-en.md).
// Cross-platform frozen RPM generator driven by components.manifest.json (shared by POSIX and Windows hardened installers and release bundler).
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

function resolveReleaseManifest(srcRoot, dstRoot) {
  const dstManifest = path.join(dstRoot, 'components.manifest.json');
  const srcManifest = path.join(srcRoot, 'components.manifest.json');
  const manifestPath = fs.existsSync(dstManifest) ? dstManifest : srcManifest;
  if (!fs.existsSync(manifestPath)) {
    throw new Error(`Missing components.manifest.json in ${dstRoot} or ${srcRoot}.`);
  }
  const st = fs.lstatSync(manifestPath);
  if (st.isSymbolicLink() || !st.isFile() || st.size > 1024 * 1024) {
    throw new Error(`Invalid components manifest file: ${manifestPath}`);
  }
  return JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
}

export async function buildReleaseRpm({
  sourceRoot,
  destinationRoot,
  profile = null,
  componentIds = null,
  rootIds = null,
  target = 'runtime',
}) {
  const srcRoot = path.resolve(sourceRoot);
  const dstRoot = path.resolve(destinationRoot);
  const sharedEntry = fs.existsSync(path.join(dstRoot, 'packages', 'shared', 'src', 'index.mjs'))
    ? path.join(dstRoot, 'packages', 'shared', 'src', 'index.mjs')
    : path.join(srcRoot, 'packages', 'shared', 'src', 'index.mjs');
  const {
    createFrozenRpm,
    getRootPluginSpecsForComponents,
    resolveProfileClosure,
    sha256Tagged,
    validateComponentsManifest,
    validateContractDecl,
  } = await import(pathToFileURL(sharedEntry).href);

  const manifest = validateComponentsManifest(resolveReleaseManifest(srcRoot, dstRoot));
  const hasNodeModules = fs.existsSync(path.join(dstRoot, 'node_modules'));

  let selectedSpecs;
  if (profile || Array.isArray(componentIds)) {
    const closure = resolveProfileClosure(manifest, { profile, componentIds });
    selectedSpecs = getRootPluginSpecsForComponents(manifest, closure.componentIds);
  } else {
    const allRootSpecs = getRootPluginSpecsForComponents(manifest);
    const rootSpecMap = new Map(allRootSpecs.map(s => [s.id, s]));
    if (Array.isArray(rootIds)) {
      selectedSpecs = rootIds.map(id => {
        const spec = rootSpecMap.get(id);
        if (!spec) throw new Error(`Unknown root plugin in components manifest: ${id}`);
        return spec;
      });
    } else {
      selectedSpecs = allRootSpecs.filter(spec => fs.existsSync(path.join(dstRoot, spec.entryPath)));
    }
  }

  const selectedIds = new Set(selectedSpecs.map(s => s.id));
  for (const spec of getRootPluginSpecsForComponents(manifest)) {
    if (spec.mandatory && !selectedIds.has(spec.id)) {
      throw new Error(`Mandatory root plugin "${spec.id}" is required in release RPM.`);
    }
  }

  const rootPlugins = [];
  for (const spec of selectedSpecs) {
    const dstContract = path.join(dstRoot, spec.contractPath);
    const srcContract = path.join(srcRoot, spec.contractPath);
    const contractFile = hasNodeModules && fs.existsSync(dstContract) ? dstContract : srcContract;
    const entryFile = path.join(dstRoot, spec.entryPath);
    if (!fs.existsSync(entryFile)) {
      throw new Error(`Missing selected root plugin entrypoint in destination: ${spec.entryPath}`);
    }
    const mod = await import(pathToFileURL(contractFile).href);
    const contract = validateContractDecl(mod.contract);
    if (contract.id !== spec.id || contract.kind !== 'root-plugin') {
      throw new Error(`Root plugin contract mismatch for ${spec.id}: got id=${contract.id}, kind=${contract.kind}.`);
    }
    const entryHash = await sha256Tagged(fs.readFileSync(entryFile));
    rootPlugins.push({
      id: contract.id,
      version: contract.version,
      entryHash,
      provides: [...contract.provides],
    });
  }
  return createFrozenRpm({ target, rootPlugins });
}

export async function writeReleaseRpmFile({
  sourceRoot,
  destinationRoot,
  outFile = null,
  profile = null,
  componentIds = null,
  rootIds = null,
  target = 'runtime',
}) {
  const rpm = await buildReleaseRpm({ sourceRoot, destinationRoot, profile, componentIds, rootIds, target });
  const targetPath = outFile ? path.resolve(outFile) : path.join(path.resolve(destinationRoot), 'rpm.json');
  const tempPath = path.join(path.dirname(targetPath), `.tmp-rpm-${crypto.randomUUID()}.json`);
  const flags = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | (fs.constants.O_NOFOLLOW || 0);
  let fd;
  try {
    fd = fs.openSync(tempPath, flags, 0o600);
    fs.writeFileSync(fd, JSON.stringify(rpm, null, 2), 'utf8');
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = undefined;
    if (process.platform !== 'win32') fs.chmodSync(tempPath, 0o600);
    fs.renameSync(tempPath, targetPath);
  } catch (error) {
    if (fd !== undefined) {
      try { fs.closeSync(fd); } catch {}
    }
    fs.rmSync(tempPath, { force: true });
    throw error;
  }
  return { rpm, rpmPath: targetPath };
}

function parseArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (!token.startsWith('--')) continue;
    const key = token.slice(2);
    const val = argv[i + 1];
    if (val === undefined || val.startsWith('--')) throw new Error(`Missing value for --${key}`);
    args[key] = val;
    i += 1;
  }
  return args;
}

function isSameExecutablePath(argvPath, modulePath) {
  if (!argvPath || !modulePath) return false;
  try {
    const a = fs.realpathSync(argvPath);
    const b = fs.realpathSync(modulePath);
    return process.platform === 'win32' ? a.toLowerCase() === b.toLowerCase() : a === b;
  } catch {
    const a = path.resolve(argvPath);
    const b = path.resolve(modulePath);
    return process.platform === 'win32' ? a.toLowerCase() === b.toLowerCase() : a === b;
  }
}

if (isSameExecutablePath(process.argv[1], import.meta.filename)) {
  const args = parseArgs(process.argv.slice(2));
  if (!args.source || !args.dest) {
    console.error('Usage: node scripts/generate-rpm.mjs --source <checkoutDir> --dest <releaseDir> [--out <rpmPath>] [--profile <name>] [--components <csv>]');
    process.exit(1);
  }
  const componentIds = args.components ? args.components.split(',').map(s => s.trim()).filter(Boolean) : null;
  const { rpm, rpmPath } = await writeReleaseRpmFile({
    sourceRoot: args.source,
    destinationRoot: args.dest,
    outFile: args.out || null,
    profile: args.profile || null,
    componentIds,
  });
  console.log(JSON.stringify({ rpmPath, manifestHash: rpm.manifestHash }));
}
