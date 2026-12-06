// SPDX-License-Identifier: AGPL-3.0-only
// This file is part of LoomWard (织盾) and is licensed under GNU AGPLv3 with Additional Terms (see LICENSE and LICENSE-ADDITIONAL_TERMS-zh-CN.md; ref: LICENSE-ADDITIONAL_TERMS-en.md).
// Minimal profile release packager and pure PQ (ML-DSA / SLH-DSA) bundle verifier.
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { canonical } from '../local/canonical.mjs';
import { sha256FileSync } from '../local/host-safety.mjs';
import {
  ALLOWED_PQ_SIGN_ALGORITHMS,
  signCanonicalPq,
  verifyCanonicalPq,
} from '../local/release-integrity.mjs';
import {
  resolveProfileClosure,
  validateComponentsManifest,
} from '../packages/shared/src/index.mjs';
import { writeReleaseRpmFile } from './generate-rpm.mjs';

export const BUNDLE_FORMAT = 'loomward-release-bundle/v1';
export const BUNDLE_SCHEMA_VERSION = 1;

const MAX_JSON_FILE_BYTES = 16 * 1024 * 1024;
const HEX_SHA256_RE = /^[a-f0-9]{64}$/;
const PQ_ALG_SET = new Set(ALLOWED_PQ_SIGN_ALGORITHMS);

const MANAGEMENT_SCRIPTS = Object.freeze([
  'host-cli.mjs',
  'generate-rpm.mjs',
  'launch-active.mjs',
  'build-release-bundle.mjs',
  'install.sh',
  'install.ps1',
  'State-Safety.ps1',
  'Secrets.ps1',
  'Manage.ps1',
  'Invoke-ActiveRelease.ps1',
  'Install-Hardened.ps1',
  'Install-NodeRuntime.ps1',
  'Download-NodeArchive.ps1',
  'Setup.ps1',
  'Approve.ps1',
  'Rotate-Secrets.ps1',
  'Test-PrivatePath.ps1',
]);

const EXECUTABLE_SCRIPTS = new Set(['install.sh']);

const ROOT_FILES = Object.freeze([
  'package.json',
  'pnpm-lock.yaml',
  'pnpm-workspace.yaml',
  'components.manifest.json',
  'LICENSE',
  'LICENSE-ADDITIONAL_TERMS-zh-CN.md',
  'LICENSE-ADDITIONAL_TERMS-en.md',
  'NOTICE',
]);

const ROOT_RUNTIME_DEP_NAMES = Object.freeze([
  'https-proxy-agent',
  'undici',
  'ws',
]);

function assertSafeRelKey(key) {
  if (typeof key !== 'string' || !key.length || key.length > 512) {
    throw new Error('Invalid relative path key in release bundle manifest.');
  }
  if (key.startsWith('/') || key.includes('\\') || key.includes('\0') || /^[A-Za-z]:/.test(key)) {
    throw new Error(`Unsafe relative path key in release bundle manifest: ${key}`);
  }
  const segments = key.split('/');
  if (segments.some(seg => !seg || seg === '.' || seg === '..' || seg === 'node_modules' || seg === '__pycache__')) {
    throw new Error(`Disallowed path segment in release bundle manifest: ${key}`);
  }
  if (segments[segments.length - 1].toLowerCase().endsWith('.pyc')) {
    throw new Error(`Compiled bytecode entry disallowed in bundle manifest: ${key}`);
  }
  return key;
}

function readRegularJsonSync(filePath, maxBytes = MAX_JSON_FILE_BYTES) {
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0) | (fs.constants.O_NONBLOCK || 0);
  const fd = fs.openSync(filePath, flags);
  try {
    const st = fs.fstatSync(fd, { bigint: true });
    if (!st.isFile() || (process.platform !== 'win32' && st.nlink !== 1n) || st.size > BigInt(maxBytes)) {
      throw new Error(`Invalid or unsafe JSON file in bundle: ${filePath}`);
    }
    return JSON.parse(fs.readFileSync(fd, 'utf8'));
  } finally {
    fs.closeSync(fd);
  }
}

function readKeyTextSync(filePath, maxBytes = 256 * 1024) {
  const resolved = path.resolve(filePath);
  const st = fs.lstatSync(resolved);
  if (st.isSymbolicLink() || !st.isFile() || st.size > maxBytes) {
    throw new Error(`Key file must be a bounded non-linked regular file: ${resolved}`);
  }
  return fs.readFileSync(resolved, 'utf8');
}

function assertNonSymlinkDir(dirPath, label) {
  const resolved = path.resolve(dirPath);
  const st = fs.lstatSync(resolved);
  if (st.isSymbolicLink() || !st.isDirectory()) {
    throw new Error(`${label} must be an ordinary non-linked directory: ${resolved}`);
  }
  return resolved;
}

function writeAtomicFileSync(targetPath, content, { mode = 0o600 } = {}) {
  const dir = path.dirname(targetPath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const temp = path.join(dir, `.tmp-${crypto.randomUUID()}`);
  const flags = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | (fs.constants.O_NOFOLLOW || 0);
  let fd;
  try {
    fd = fs.openSync(temp, flags, mode);
    fs.writeFileSync(fd, content, 'utf8');
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = undefined;
    if (process.platform !== 'win32') fs.chmodSync(temp, mode);
    fs.renameSync(temp, targetPath);
  } catch (error) {
    if (fd !== undefined) {
      try { fs.closeSync(fd); } catch {}
    }
    fs.rmSync(temp, { force: true });
    throw error;
  }
}

function copyRegularFileSync(srcFile, dstFile, { executable = false } = {}) {
  const st = fs.lstatSync(srcFile);
  if (st.isSymbolicLink() || !st.isFile()) {
    throw new Error(`Refusing non-regular or symlinked file in release bundle: ${srcFile}`);
  }
  fs.mkdirSync(path.dirname(dstFile), { recursive: true, mode: 0o700 });
  fs.copyFileSync(srcFile, dstFile);
  if (process.platform !== 'win32') {
    fs.chmodSync(dstFile, executable ? 0o700 : 0o600);
  }
}

function copyFilteredTreeSync(srcDir, dstDir, { skipDirs = new Set(), skipDotfiles = true } = {}) {
  assertNonSymlinkDir(srcDir, 'Source subtree');
  fs.mkdirSync(dstDir, { recursive: true, mode: 0o700 });
  for (const entry of fs.readdirSync(srcDir, { withFileTypes: true })) {
    if (entry.name === 'node_modules' || entry.name === '__pycache__') continue;
    if (skipDotfiles && entry.name.startsWith('.')) continue;
    if (entry.isSymbolicLink()) {
      throw new Error(`Refusing symbolic link in source tree: ${path.join(srcDir, entry.name)}`);
    }
    const src = path.join(srcDir, entry.name);
    const dst = path.join(dstDir, entry.name);
    if (entry.isDirectory()) {
      if (skipDirs.has(entry.name)) continue;
      copyFilteredTreeSync(src, dst, { skipDirs, skipDotfiles });
    } else if (entry.isFile()) {
      if (entry.name.toLowerCase().endsWith('.pyc')) continue;
      copyRegularFileSync(src, dst);
    } else {
      throw new Error(`Refusing non-regular entry in source tree: ${src}`);
    }
  }
}

function copyExternalPackageContentsSync(srcRealDir, dstDir) {
  const st = fs.statSync(srcRealDir);
  if (!st.isDirectory()) {
    throw new Error(`Resolved dependency path is not a directory: ${srcRealDir}`);
  }
  fs.mkdirSync(dstDir, { recursive: true, mode: 0o700 });
  for (const entry of fs.readdirSync(srcRealDir, { withFileTypes: true })) {
    if (entry.name === 'node_modules' || entry.name === '.bin' || entry.name === '__pycache__') continue;
    const src = path.join(srcRealDir, entry.name);
    const dst = path.join(dstDir, entry.name);
    if (entry.isSymbolicLink()) {
      throw new Error(`Refusing internal symbolic link inside npm dependency: ${src}`);
    }
    if (entry.isDirectory()) {
      copyExternalPackageContentsSync(src, dst);
    } else if (entry.isFile()) {
      if (entry.name.toLowerCase().endsWith('.pyc')) continue;
      fs.copyFileSync(src, dst);
      if (process.platform !== 'win32') fs.chmodSync(dst, 0o600);
    }
  }
}

function packageContainerNodeModules(realPkgDir, pkgName) {
  const parent = path.dirname(realPkgDir);
  if (pkgName.startsWith('@')) {
    return path.dirname(parent);
  }
  return parent;
}

function findInstalledDepDir(depName, searchNodeModulesDirs) {
  for (const nmDir of searchNodeModulesDirs) {
    if (!nmDir) continue;
    const candidate = path.join(nmDir, depName);
    if (fs.existsSync(path.join(candidate, 'package.json'))) {
      return fs.realpathSync(candidate);
    }
  }
  return null;
}

function installExternalDependenciesSync({ sourceRoot, outDir, closure }) {
  const nmOut = path.join(outDir, 'node_modules');
  fs.mkdirSync(nmOut, { recursive: true, mode: 0o700 });

  const componentIds = new Set(closure.componentIds);
  const rootPkg = readRegularJsonSync(path.join(sourceRoot, 'package.json'));
  const rootDeps = rootPkg?.dependencies || {};

  const seeds = [];
  for (const name of ROOT_RUNTIME_DEP_NAMES) {
    if (Object.hasOwn(rootDeps, name)) {
      seeds.push({ name, fromDir: path.join(sourceRoot, 'node_modules') });
    }
  }
  if (componentIds.has('cloud-relay') && Object.hasOwn(rootDeps, '@cloudflare/workers-oauth-provider')) {
    seeds.push({ name: '@cloudflare/workers-oauth-provider', fromDir: path.join(sourceRoot, 'node_modules') });
  }
  for (const comp of closure.components) {
    const pkgPath = path.join(sourceRoot, comp.packageDir, 'package.json');
    if (!fs.existsSync(pkgPath)) continue;
    const pkg = readRegularJsonSync(pkgPath);
    for (const depName of Object.keys(pkg?.dependencies || {})) {
      if (depName.startsWith('@loomward/')) continue;
      seeds.push({ name: depName, fromDir: path.join(sourceRoot, comp.packageDir, 'node_modules') });
    }
  }

  const placedTopLevel = new Map();
  const visitedAtTarget = new Set();

  function installPackage(pkgName, preferredSearchDirs, targetNmDir) {
    const resolvedReal = findInstalledDepDir(pkgName, [
      ...preferredSearchDirs,
      path.join(sourceRoot, 'node_modules'),
    ]);
    if (!resolvedReal) {
      throw new Error(
        `Missing production dependency "${pkgName}" under ${sourceRoot}. Run "pnpm install --frozen-lockfile" first.`,
      );
    }
    const pkgMeta = JSON.parse(fs.readFileSync(path.join(resolvedReal, 'package.json'), 'utf8'));
    const version = String(pkgMeta.version || '0.0.0');

    let finalNmDir = targetNmDir;
    const existingTopVersion = placedTopLevel.get(pkgName);
    if (finalNmDir === nmOut) {
      if (!existingTopVersion) {
        placedTopLevel.set(pkgName, version);
      } else if (existingTopVersion !== version) {
        // Conflict only occurs if nested; caller passes parent/node_modules when nesting is needed.
        throw new Error(`Unexpected top-level dependency version conflict for "${pkgName}" (${existingTopVersion} vs ${version}).`);
      }
    }

    const pkgDestDir = path.join(finalNmDir, pkgName);
    const visitKey = `${pkgDestDir}::${resolvedReal}`;
    if (visitedAtTarget.has(visitKey)) return;
    visitedAtTarget.add(visitKey);

    if (!fs.existsSync(path.join(pkgDestDir, 'package.json'))) {
      copyExternalPackageContentsSync(resolvedReal, pkgDestDir);
    }

    const siblingNm = packageContainerNodeModules(resolvedReal, pkgName);
    const nextSearchDirs = [
      path.join(resolvedReal, 'node_modules'),
      siblingNm,
      path.join(sourceRoot, 'node_modules'),
    ];
    for (const subDep of Object.keys(pkgMeta.dependencies || {})) {
      const subReal = findInstalledDepDir(subDep, nextSearchDirs);
      if (!subReal) {
        throw new Error(`Missing transitive dependency "${subDep}" required by "${pkgName}@${version}".`);
      }
      const subMeta = JSON.parse(fs.readFileSync(path.join(subReal, 'package.json'), 'utf8'));
      const subVer = String(subMeta.version || '0.0.0');
      const topVer = placedTopLevel.get(subDep);
      const subTargetNm = !topVer || topVer === subVer
        ? nmOut
        : path.join(pkgDestDir, 'node_modules');
      installPackage(subDep, nextSearchDirs, subTargetNm);
    }
  }

  for (const seed of seeds) {
    installPackage(seed.name, [seed.fromDir, path.join(sourceRoot, 'node_modules')], nmOut);
  }
}

function createWorkspaceReexportShimsSync({ sourceRoot, outDir, closure }) {
  const nmOut = path.join(outDir, 'node_modules');
  fs.mkdirSync(nmOut, { recursive: true, mode: 0o700 });

  for (const comp of closure.components) {
    const srcPkgPath = path.join(sourceRoot, comp.packageDir, 'package.json');
    if (!fs.existsSync(srcPkgPath)) {
      throw new Error(`Missing package.json for component "${comp.id}" at ${comp.packageDir}.`);
    }
    const srcPkg = readRegularJsonSync(srcPkgPath);
    const shimDir = path.join(nmOut, comp.packageName);
    fs.mkdirSync(shimDir, { recursive: true, mode: 0o700 });

    const exportsMap = srcPkg.exports && typeof srcPkg.exports === 'object'
      ? srcPkg.exports
      : srcPkg.main
        ? { '.': srcPkg.main }
        : { '.': './src/index.mjs' };

    const newExports = {};
    const usedShimNames = new Set();
    for (const [expKey, expTarget] of Object.entries(exportsMap)) {
      if (typeof expTarget !== 'string' || !expTarget.startsWith('./')) {
        throw new Error(`Unsupported export target in ${comp.packageName}: ${expKey} -> ${String(expTarget)}`);
      }
      const cleanTarget = expTarget.slice(2);
      const targetAbs = path.join(outDir, comp.packageDir, cleanTarget);
      if (!fs.existsSync(targetAbs)) {
        throw new Error(`Bundled component "${comp.id}" is missing exported target "${cleanTarget}".`);
      }
      const shimFileName = expKey === '.'
        ? 'index.mjs'
        : `sub-${expKey.slice(2).replace(/[^A-Za-z0-9_-]/g, '_')}.mjs`;
      if (usedShimNames.has(shimFileName)) {
        throw new Error(`Shim filename collision in ${comp.packageName}: ${shimFileName}`);
      }
      usedShimNames.add(shimFileName);
      newExports[expKey] = `./${shimFileName}`;

      const importSpec = `../../../${comp.packageDir}/${cleanTarget}`;
      const targetText = fs.readFileSync(targetAbs, 'utf8');
      const hasDefault = /\bexport\s+default\b/.test(targetText);
      const shimBody = [
        `export * from ${JSON.stringify(importSpec)};`,
        ...(hasDefault ? [`export { default } from ${JSON.stringify(importSpec)};`] : []),
        '',
      ].join('\n');
      writeAtomicFileSync(path.join(shimDir, shimFileName), shimBody, { mode: 0o600 });
    }

    const shimPkg = {
      name: srcPkg.name,
      version: srcPkg.version,
      private: true,
      type: srcPkg.type || 'module',
      ...(newExports['.'] ? { main: newExports['.'] } : {}),
      exports: newExports,
    };
    writeAtomicFileSync(path.join(shimDir, 'package.json'), JSON.stringify(shimPkg, null, 2) + '\n', { mode: 0o600 });
  }
}

function collectDeterministicFilesSync(baseDir, { skipRootFiles = new Set(), skipRootDirs = new Set(), includeNodeModulesOnly = false } = {}) {
  const files = new Map();
  const rootPrefix = includeNodeModulesOnly ? path.join(baseDir, 'node_modules') : baseDir;
  if (includeNodeModulesOnly && !fs.existsSync(rootPrefix)) {
    throw new Error('Bundle declares includesNodeModules=true but node_modules directory is missing.');
  }

  function walk(currentDir, currentRelPrefix) {
    const st = fs.lstatSync(currentDir);
    if (st.isSymbolicLink() || !st.isDirectory()) {
      throw new Error(`Refusing symbolic link or non-directory inside release bundle: ${currentRelPrefix || '.'}`);
    }
    const entries = fs.readdirSync(currentDir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (entry.isSymbolicLink()) {
        throw new Error(`Refusing symbolic link inside release bundle: ${currentRelPrefix ? `${currentRelPrefix}/${entry.name}` : entry.name}`);
      }
      const rel = currentRelPrefix ? `${currentRelPrefix}/${entry.name}` : entry.name;
      const full = path.join(currentDir, entry.name);
      if (entry.isDirectory()) {
        if (!includeNodeModulesOnly && currentDir === baseDir && skipRootDirs.has(entry.name)) continue;
        if (entry.name === '__pycache__') continue;
        walk(full, rel);
      } else if (entry.isFile()) {
        if (!includeNodeModulesOnly && currentDir === baseDir && skipRootFiles.has(entry.name)) continue;
        if (entry.name.toLowerCase().endsWith('.pyc')) continue;
        files.set(rel, sha256FileSync(full));
      } else {
        throw new Error(`Refusing non-regular entry inside release bundle: ${rel}`);
      }
    }
  }

  walk(rootPrefix, '');
  return Object.fromEntries([...files.entries()].sort(([a], [b]) => a.localeCompare(b)));
}

function computeNodeModulesDigest(bundleDir) {
  const map = collectDeterministicFilesSync(bundleDir, { includeNodeModulesOnly: true });
  const h = crypto.createHash('sha256');
  for (const [rel, sha] of Object.entries(map)) {
    h.update(`${rel}:${sha}\n`);
  }
  return `sha256:${h.digest('hex')}`;
}

export function generatePqSigningKeyPair({ algorithm = 'ml-dsa-65' } = {}) {
  if (typeof algorithm !== 'string' || !PQ_ALG_SET.has(algorithm)) {
    throw new TypeError(
      `Unsupported signing algorithm "${String(algorithm)}": only PQ signatures (${ALLOWED_PQ_SIGN_ALGORITHMS.join(', ')}) are permitted.`,
    );
  }
  const { publicKey, privateKey } = crypto.generateKeyPairSync(algorithm);
  return Object.freeze({
    algorithm,
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
  });
}

export async function buildReleaseBundle({
  sourceRoot,
  outDir,
  profile = 'desktop',
  componentIds = null,
  archivePath = null,
  includeNodeModules = false,
  privateKeyPem = null,
  algorithm = 'ml-dsa-65',
  keyId = null,
  generatedAt = null,
} = {}) {
  if (!sourceRoot || !outDir) {
    throw new Error('buildReleaseBundle requires sourceRoot and outDir.');
  }
  const resolvedSource = assertNonSymlinkDir(sourceRoot, 'sourceRoot');
  const resolvedOutDir = path.resolve(outDir);
  if (resolvedOutDir === resolvedSource || resolvedOutDir.startsWith(resolvedSource + path.sep)) {
    const rel = path.relative(resolvedSource, resolvedOutDir).split(path.sep)[0];
    if (['packages', 'plugins', 'local', 'scripts', 'cloud', 'container', 'node_modules'].includes(rel)) {
      throw new Error(`outDir must not overwrite workspace directory "${rel}".`);
    }
  }

  const manifestRaw = readRegularJsonSync(path.join(resolvedSource, 'components.manifest.json'));
  const compManifest = validateComponentsManifest(manifestRaw);
  const closure = resolveProfileClosure(compManifest, { profile, componentIds });
  const rootPkg = readRegularJsonSync(path.join(resolvedSource, 'package.json'));

  if (fs.existsSync(resolvedOutDir)) {
    assertNonSymlinkDir(resolvedOutDir, 'outDir');
    const existing = fs.readdirSync(resolvedOutDir);
    if (existing.length > 0) {
      throw new Error(`Release bundle destination directory must be empty: ${resolvedOutDir}`);
    }
  } else {
    fs.mkdirSync(resolvedOutDir, { recursive: true, mode: 0o700 });
  }
  if (process.platform !== 'win32') fs.chmodSync(resolvedOutDir, 0o700);

  for (const comp of closure.components) {
    for (const relPath of comp.runtimePaths) {
      assertSafeRelKey(relPath);
      const src = path.join(resolvedSource, relPath);
      const dst = path.join(resolvedOutDir, relPath);
      if (!fs.existsSync(src)) {
        throw new Error(`Missing runtimePath "${relPath}" for component "${comp.id}".`);
      }
      const st = fs.lstatSync(src);
      if (st.isSymbolicLink()) {
        throw new Error(`Refusing symbolic link runtimePath: ${src}`);
      }
      if (st.isDirectory()) {
        copyFilteredTreeSync(src, dst, { skipDirs: new Set(['test']) });
      } else if (st.isFile()) {
        copyRegularFileSync(src, dst);
      } else {
        throw new Error(`Invalid runtimePath entry type: ${src}`);
      }
    }
  }

  for (const scriptName of MANAGEMENT_SCRIPTS) {
    const src = path.join(resolvedSource, 'scripts', scriptName);
    if (!fs.existsSync(src)) continue;
    copyRegularFileSync(src, path.join(resolvedOutDir, 'scripts', scriptName), {
      executable: EXECUTABLE_SCRIPTS.has(scriptName),
    });
  }

  for (const fileName of ROOT_FILES) {
    const src = path.join(resolvedSource, fileName);
    if (!fs.existsSync(src)) continue;
    copyRegularFileSync(src, path.join(resolvedOutDir, fileName));
  }

  let nodeModulesDigest = null;
  if (includeNodeModules) {
    installExternalDependenciesSync({ sourceRoot: resolvedSource, outDir: resolvedOutDir, closure });
    createWorkspaceReexportShimsSync({ sourceRoot: resolvedSource, outDir: resolvedOutDir, closure });
    nodeModulesDigest = computeNodeModulesDigest(resolvedOutDir);
  }

  const { rpm } = await writeReleaseRpmFile({
    sourceRoot: resolvedSource,
    destinationRoot: resolvedOutDir,
    profile,
    componentIds,
    target: 'runtime',
  });

  const files = collectDeterministicFilesSync(resolvedOutDir, {
    skipRootDirs: new Set(['node_modules']),
    skipRootFiles: new Set(['bundle.manifest.json', 'bundle.manifest.sig.json']),
  });

  const bundleManifest = {
    schemaVersion: BUNDLE_SCHEMA_VERSION,
    format: BUNDLE_FORMAT,
    name: String(rootPkg?.name || 'loomward'),
    version: String(rootPkg?.version || '0.0.0'),
    profile: profile ?? null,
    components: [...closure.componentIds],
    rootPlugins: closure.rootPlugins.map(c => c.id),
    extensions: closure.extensions.map(c => c.id),
    mandatoryInspectors: [...closure.mandatoryInspectors],
    rpmManifestHash: rpm.manifestHash,
    includesNodeModules: Boolean(includeNodeModules),
    nodeModulesDigest,
    generatedAt: generatedAt || new Date().toISOString(),
    fileCount: Object.keys(files).length,
    files,
  };
  writeAtomicFileSync(
    path.join(resolvedOutDir, 'bundle.manifest.json'),
    JSON.stringify(bundleManifest, null, 2) + '\n',
    { mode: 0o600 },
  );

  let sigDoc = null;
  if (privateKeyPem) {
    const manifestSha256 = crypto
      .createHash('sha256')
      .update(Buffer.from(canonical(bundleManifest), 'utf8'))
      .digest('hex');
    const signed = signCanonicalPq(bundleManifest, privateKeyPem, { algorithm });
    sigDoc = {
      schemaVersion: BUNDLE_SCHEMA_VERSION,
      manifestSha256,
      algorithm: signed.algorithm,
      ...(typeof keyId === 'string' && keyId.trim() ? { keyId: keyId.trim() } : {}),
      signature: signed.signature,
    };
    writeAtomicFileSync(
      path.join(resolvedOutDir, 'bundle.manifest.sig.json'),
      JSON.stringify(sigDoc, null, 2) + '\n',
      { mode: 0o600 },
    );
  }

  let resolvedArchive = null;
  if (archivePath) {
    resolvedArchive = path.resolve(archivePath);
    fs.mkdirSync(path.dirname(resolvedArchive), { recursive: true, mode: 0o700 });
    execFileSync('tar', ['-czf', resolvedArchive, '-C', resolvedOutDir, '.'], {
      stdio: 'pipe',
      timeout: 120_000,
    });
    if (process.platform !== 'win32') fs.chmodSync(resolvedArchive, 0o600);
  }

  return Object.freeze({
    outDir: resolvedOutDir,
    archivePath: resolvedArchive,
    manifest: bundleManifest,
    signature: sigDoc,
    rpm,
  });
}

export function verifyReleaseBundle({
  bundleDir,
  publicKeyPem = null,
  requireSignature = true,
  expectedProfile = null,
} = {}) {
  if (!bundleDir) {
    throw new Error('verifyReleaseBundle requires bundleDir.');
  }
  const resolvedBundle = assertNonSymlinkDir(bundleDir, 'bundleDir');
  const manifestPath = path.join(resolvedBundle, 'bundle.manifest.json');
  if (!fs.existsSync(manifestPath)) {
    throw new Error(`Release bundle missing bundle.manifest.json: ${resolvedBundle}`);
  }
  const manifest = readRegularJsonSync(manifestPath);
  if (manifest?.schemaVersion !== BUNDLE_SCHEMA_VERSION || manifest?.format !== BUNDLE_FORMAT) {
    throw new Error(`Unsupported release bundle format: ${String(manifest?.format || 'unknown')}`);
  }
  if (!manifest.files || typeof manifest.files !== 'object' || Array.isArray(manifest.files)) {
    throw new Error('Release bundle manifest is missing files inventory.');
  }
  if (expectedProfile !== null && expectedProfile !== undefined && manifest.profile !== expectedProfile) {
    throw new Error(`Release bundle profile mismatch: expected "${expectedProfile}", got "${String(manifest.profile)}".`);
  }

  const compManifestPath = path.join(resolvedBundle, 'components.manifest.json');
  if (!fs.existsSync(compManifestPath)) {
    throw new Error('Release bundle missing components.manifest.json.');
  }
  const compManifest = validateComponentsManifest(readRegularJsonSync(compManifestPath));
  if (!Array.isArray(manifest.components) || !manifest.components.length) {
    throw new Error('Release bundle manifest missing components list.');
  }
  const resolvedClosure = resolveProfileClosure(compManifest, {
    ...(manifest.profile ? { profile: manifest.profile } : {}),
    componentIds: manifest.components,
  });
  const actualCompSorted = [...manifest.components].sort();
  const expectedCompSorted = [...resolvedClosure.componentIds].sort();
  if (
    actualCompSorted.length !== expectedCompSorted.length
    || !actualCompSorted.every((c, idx) => c === expectedCompSorted[idx])
  ) {
    throw new Error('Release bundle component list does not match valid dependency closure.');
  }
  if (manifest.profile) {
    const baseClosure = resolveProfileClosure(compManifest, { profile: manifest.profile });
    const actualSet = new Set(manifest.components);
    for (const reqId of baseClosure.componentIds) {
      if (!actualSet.has(reqId)) {
        throw new Error(`Release bundle missing required component "${reqId}" for profile "${manifest.profile}".`);
      }
    }
  }

  const expectedHashes = new Map();
  for (const [rawKey, rawHash] of Object.entries(manifest.files)) {
    const rel = assertSafeRelKey(rawKey);
    if (typeof rawHash !== 'string' || !HEX_SHA256_RE.test(rawHash)) {
      throw new Error(`Invalid SHA-256 digest in bundle manifest for ${rel}.`);
    }
    expectedHashes.set(rel, rawHash);
  }
  if (expectedHashes.size === 0 || manifest.fileCount !== expectedHashes.size) {
    throw new Error('Release bundle manifest fileCount does not match files map.');
  }

  const nmPath = path.join(resolvedBundle, 'node_modules');
  const nmStat = fs.lstatSync(nmPath, { throwIfNoEntry: false });
  if (nmStat?.isSymbolicLink()) {
    throw new Error('Refusing symbolic link at node_modules in release bundle.');
  }
  const nmExists = Boolean(nmStat);
  if (manifest.includesNodeModules === true) {
    if (!nmExists) {
      throw new Error('Release bundle declares includesNodeModules=true but node_modules is missing.');
    }
    const recomputedNmDigest = computeNodeModulesDigest(resolvedBundle);
    if (recomputedNmDigest !== manifest.nodeModulesDigest) {
      throw new Error('Release bundle node_modules digest mismatch.');
    }
  } else if (nmExists) {
    throw new Error('Release bundle contains unexpected node_modules not covered by manifest.');
  }

  const actualFiles = collectDeterministicFilesSync(resolvedBundle, {
    skipRootDirs: new Set(['node_modules']),
    skipRootFiles: new Set(['bundle.manifest.json', 'bundle.manifest.sig.json']),
  });
  const expectedKeys = [...expectedHashes.keys()].sort();
  const actualKeys = Object.keys(actualFiles).sort();
  if (
    expectedKeys.length !== actualKeys.length
    || !expectedKeys.every((k, i) => k === actualKeys[i])
  ) {
    const missing = expectedKeys.filter(k => !Object.hasOwn(actualFiles, k));
    const extra = actualKeys.filter(k => !expectedHashes.has(k));
    throw new Error(
      `Release bundle file inventory mismatch (missing=${missing.slice(0, 3).join(',') || 'none'}, extra=${extra.slice(0, 3).join(',') || 'none'}).`,
    );
  }
  for (const rel of expectedKeys) {
    if (actualFiles[rel] !== expectedHashes.get(rel)) {
      throw new Error(`Release bundle SHA-256 verification failed for ${rel}.`);
    }
  }

  const rpmPath = path.join(resolvedBundle, 'rpm.json');
  if (!fs.existsSync(rpmPath)) {
    throw new Error('Release bundle missing rpm.json.');
  }
  const rpmDoc = readRegularJsonSync(rpmPath);
  if (rpmDoc?.manifestHash !== manifest.rpmManifestHash) {
    throw new Error('Release bundle rpm.json manifestHash mismatch.');
  }

  const sigPath = path.join(resolvedBundle, 'bundle.manifest.sig.json');
  if (requireSignature && !publicKeyPem) {
    throw new Error('Release bundle PQ signature verification requires --pubkey (or explicit --allow-unsigned for local dev bundles).');
  }
  let sigDoc = null;
  if (publicKeyPem) {
    if (!fs.existsSync(sigPath)) {
      throw new Error('Release bundle missing bundle.manifest.sig.json required for signature verification.');
    }
    sigDoc = readRegularJsonSync(sigPath);
    if (sigDoc?.schemaVersion !== BUNDLE_SCHEMA_VERSION) {
      throw new Error('Invalid release bundle signature schemaVersion.');
    }
    const manifestSha256 = crypto
      .createHash('sha256')
      .update(Buffer.from(canonical(manifest), 'utf8'))
      .digest('hex');
    if (sigDoc.manifestSha256 !== manifestSha256) {
      throw new Error('Release bundle signature manifestSha256 mismatch.');
    }
    const ok = verifyCanonicalPq(manifest, sigDoc, publicKeyPem);
    if (!ok) {
      throw new Error('Release bundle PQ signature verification failed.');
    }
  }

  return Object.freeze({
    bundleDir: resolvedBundle,
    profile: manifest.profile ?? null,
    version: manifest.version,
    components: Object.freeze([...manifest.components]),
    rootPlugins: Object.freeze([...(manifest.rootPlugins || [])]),
    extensions: Object.freeze([...(manifest.extensions || [])]),
    mandatoryInspectors: Object.freeze([...(manifest.mandatoryInspectors || [])]),
    rpmManifestHash: manifest.rpmManifestHash,
    fileCount: manifest.fileCount,
    includesNodeModules: Boolean(manifest.includesNodeModules),
    verifiedSignature: Boolean(publicKeyPem),
    algorithm: sigDoc?.algorithm ?? null,
  });
}

function parseCliArgs(argv) {
  const [command, ...rest] = argv;
  if (!command || command === '--help' || command === '-h') {
    return { command: 'help', flags: {} };
  }
  const flags = {};
  const needsValue = new Set([
    'source',
    'out',
    'profile',
    'components',
    'archive',
    'sign-key',
    'algorithm',
    'key-id',
    'bundle',
    'pubkey',
    'out-private',
    'out-public',
  ]);
  for (let i = 0; i < rest.length; i += 1) {
    const token = rest[i];
    if (token === '--help' || token === '-h') return { command: 'help', flags };
    if (!token.startsWith('--')) {
      throw new Error(`Unexpected positional argument: ${token}`);
    }
    const eq = token.indexOf('=');
    const key = token.slice(2, eq < 0 ? undefined : eq);
    if (eq >= 0) {
      flags[key] = token.slice(eq + 1);
    } else if (!needsValue.has(key)) {
      flags[key] = true;
    } else {
      const next = rest[i + 1];
      if (next === undefined || next.startsWith('--')) {
        throw new Error(`Missing value for --${key}`);
      }
      flags[key] = next;
      i += 1;
    }
  }
  return { command, flags };
}

function printUsage() {
  console.log([
    'Usage:',
    '  node scripts/build-release-bundle.mjs keygen --out-private <pem> --out-public <pem> [--algorithm ml-dsa-65]',
    '  node scripts/build-release-bundle.mjs build [--source <dir>] [--profile <local-core|desktop|remote|full>] [--components <csv>] --out <dir> [--archive <file.tar.gz>] [--include-deps] [--sign-key <pem>] [--algorithm ml-dsa-65] [--key-id <id>]',
    '  node scripts/build-release-bundle.mjs verify --bundle <dir> [--pubkey <pem>] [--profile <name>] [--allow-unsigned]',
  ].join('\n'));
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

async function runCli() {
  const { command, flags } = parseCliArgs(process.argv.slice(2));
  if (command === 'help') {
    printUsage();
    return;
  }
  if (command === 'keygen') {
    if (!flags['out-private'] || !flags['out-public']) {
      throw new Error('keygen requires --out-private and --out-public.');
    }
    const privPath = path.resolve(flags['out-private']);
    const pubPath = path.resolve(flags['out-public']);
    if (!flags.force && (fs.existsSync(privPath) || fs.existsSync(pubPath))) {
      throw new Error('Key output file already exists (pass --force to overwrite).');
    }
    const kp = generatePqSigningKeyPair({ algorithm: flags.algorithm || 'ml-dsa-65' });
    writeAtomicFileSync(privPath, kp.privateKeyPem, { mode: 0o600 });
    writeAtomicFileSync(pubPath, kp.publicKeyPem, { mode: 0o644 });
    console.log(JSON.stringify({ algorithm: kp.algorithm, privateKey: privPath, publicKey: pubPath }, null, 2));
    return;
  }
  if (command === 'build') {
    if (!flags.out) {
      throw new Error('build requires --out <dir>.');
    }
    const sourceRoot = path.resolve(flags.source || path.join(import.meta.dirname, '..'));
    const rawProfile = flags.profile === undefined ? 'desktop' : (flags.profile === 'none' || flags.profile === '' ? null : flags.profile);
    const componentIds = flags.components
      ? String(flags.components).split(',').map(s => s.trim()).filter(Boolean)
      : null;
    const privateKeyPem = flags['sign-key'] ? readKeyTextSync(flags['sign-key']) : null;
    const res = await buildReleaseBundle({
      sourceRoot,
      outDir: flags.out,
      profile: rawProfile,
      componentIds,
      archivePath: flags.archive || null,
      includeNodeModules: Boolean(flags['include-deps']),
      privateKeyPem,
      algorithm: flags.algorithm || 'ml-dsa-65',
      keyId: flags['key-id'] || null,
    });
    console.log(JSON.stringify({
      outDir: res.outDir,
      archivePath: res.archivePath,
      profile: res.manifest.profile,
      components: res.manifest.components,
      rpmManifestHash: res.manifest.rpmManifestHash,
      includesNodeModules: res.manifest.includesNodeModules,
      signed: Boolean(res.signature),
      algorithm: res.signature?.algorithm ?? null,
      fileCount: res.manifest.fileCount,
    }, null, 2));
    return;
  }
  if (command === 'verify') {
    if (!flags.bundle) {
      throw new Error('verify requires --bundle <dir>.');
    }
    const allowUnsigned = Boolean(flags['allow-unsigned']);
    const pubPem = flags.pubkey ? readKeyTextSync(flags.pubkey) : null;
    const summary = verifyReleaseBundle({
      bundleDir: flags.bundle,
      publicKeyPem: pubPem,
      requireSignature: !allowUnsigned,
      expectedProfile: flags.profile || null,
    });
    console.log(JSON.stringify(summary, null, 2));
    return;
  }
  throw new Error(`Unknown command "${command}".`);
}

if (isSameExecutablePath(process.argv[1], import.meta.filename)) {
  runCli().catch(error => {
    console.error(error?.message || 'Release bundle command failed.');
    process.exitCode = 1;
  });
}
