// SPDX-License-Identifier: AGPL-3.0-only
// This file is part of AgentDock Bridge and is licensed under GNU AGPLv3 with Additional Terms (see LICENSE and LICENSE-ADDITIONAL_TERMS-zh-CN.md; ref: LICENSE-ADDITIONAL_TERMS-en.md).
import { fetchHealth } from '../local/public-health.mjs';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import readline from 'node:readline/promises';
import { execFileSync, spawn } from 'node:child_process';
import { beneath } from '../local/file-safety.mjs';
import { normalizeNativeServices } from '../local/native-services.mjs';
import { defaultDockerContext } from '../local/sandbox.mjs';
import { isLocalDockerEndpoint } from '../local/docker-query.mjs';
import { proxyCandidates } from '../local/connector.mjs';
import {
  assertConfigOutsideWorkspace,
  capabilityFilePath,
  loadWorkspaceRootsFromStateConfig,
  writeCapabilitiesSync,
} from '../local/capabilities.mjs';
import { mcpServersFilePath } from '../local/mcp-registry.mjs';
import {
  deletePasskeySync,
  issueSetupTicketSync,
  publicWebUiAuthSummary,
  readWebUiAuthSync,
  resetWebUiAuthSync,
  setStrongPasswordSync,
  validateStrongPassword,
  webuiAuthFilePath,
} from '../local/webui-auth.mjs';
import { isLoopbackHost, defaultServiceController } from '../local/host-status.mjs';
import {
  assertPlainLocalPath,
  assertPrivateFile,
  assertPrivateState,
  assertPinnedNode,
  protectedExecutionMode,
  assertTrustedBinary,
  assertWriteProtectedPath,
  assertConnectorStopped,
  clearNodeOverrides,
  findOwnedProcess,
  getProcessIdentity,
  sanitizedToolEnv,
  sha256FileSync,
} from '../local/host-safety.mjs';
import { ensurePinnedNodeRuntime } from '../local/node-toolchains.mjs';
import {
  SECRET_META_FILE,
  createSecrets,
  exportSecretsSync,
  rotateSecretsSync,
  uploadSecretsSync,
} from '../local/host-secrets.mjs';

export function defaultStateDirectory() {
  return path.join(os.homedir(), '.agentdock-bridge');
}

function parseCliArgs(argv) {
  const [command, ...rest] = argv;
  const flags = {};
  const positionals = [];
  const repeatable = new Set(['workspace', 'extra-workspace', 'service-name']);
  const needsValue = new Set(['state-dir', 'roots', 'origin', 'secret-backend', 'mode', 'profile', 'source-dir',
    'image', 'context', 'docker', 'proxy', 'wrangler', 'wrangler-config', 'allow-outbound', 'host', 'port', 'id', ...repeatable]);
  for (let i = 0; i < rest.length; i++) {
    const token = rest[i];
    if (!token.startsWith('--')) {
      positionals.push(token);
      continue;
    }
    const eq = token.indexOf('=');
    const key = token.slice(2, eq < 0 ? undefined : eq);
    let value;
    if (eq >= 0) value = token.slice(eq + 1);
    else if (rest[i + 1] !== undefined && !rest[i + 1].startsWith('--')) value = rest[++i];
    else if (needsValue.has(key)) throw new Error(`Missing value for --${key}`);
    else value = 'true';
    if (repeatable.has(key)) (flags[key] ??= []).push(value);
    else flags[key] = value;
  }
  return { command, flags, positionals };
}

function shellQuote(value) {
  return `'${String(value).replaceAll("'", "'\\''")}'`;
}

function writePrivateFileSync(filePath, content, { mode = 0o600, ext = '.tmp' } = {}) {
  const dir = path.dirname(filePath);
  const temp = path.join(dir, `.tmp-${crypto.randomUUID()}${ext}`);
  let fd;
  try {
    fd = fs.openSync(temp, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | (fs.constants.O_NOFOLLOW || 0), mode);
    fs.writeFileSync(fd, content, 'utf8');
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = undefined;
    fs.chmodSync(temp, mode);
    fs.renameSync(temp, filePath);
  } catch (error) {
    if (fd !== undefined) {
      try { fs.closeSync(fd); } catch {}
    }
    fs.rmSync(temp, { force: true });
    throw error;
  }
}

function writePrivateJsonSync(filePath, data) {
  writePrivateFileSync(filePath, JSON.stringify(data, null, 2), { mode: 0o600, ext: '.json' });
}

function writePrivateTextFileSync(filePath, content, mode = 0o600) {
  writePrivateFileSync(filePath, content, { mode, ext: '.tmp' });
}

function writeExecutableWrapperSync(filePath, content) {
  writePrivateFileSync(filePath, content, { mode: 0o700, ext: '.sh' });
}

export function findDockerExecutable(explicitPath) {
  const candidates = [];
  if (explicitPath) candidates.push(explicitPath);
  for (const dir of (process.env.PATH || '').split(path.delimiter).filter(Boolean)) {
    candidates.push(path.join(dir, 'docker'));
  }
  candidates.push(
    '/usr/bin/docker',
    '/usr/local/bin/docker',
    '/opt/homebrew/bin/docker',
    '/Applications/Docker.app/Contents/Resources/bin/docker',
  );
  for (const candidate of candidates) {
    try {
      const resolved = fs.realpathSync(candidate);
      const stat = fs.statSync(resolved);
      if (stat.isFile() && (stat.mode & 0o111) !== 0) return resolved;
    } catch { /* Try next candidate. */ }
  }
  throw new Error('Cannot locate a usable Docker CLI executable.');
}

function validateDockerContextName(context) {
  if (typeof context !== 'string' || !/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$/.test(context)) {
    throw new Error(`Invalid Docker context name: '${String(context)}'`);
  }
  return context;
}

function resolveDockerContext(dockerPath, explicitContext) {
  if (explicitContext) return validateDockerContextName(explicitContext);
  try {
    const active = execFileSync(dockerPath, ['context', 'show'], {
      encoding: 'utf8',
      timeout: 10000,
      env: sanitizedToolEnv(),
      stdio: ['ignore', 'pipe', 'ignore'],
    }).trim();
    if (active) return validateDockerContextName(active);
  } catch { /* Fall back to platform default context. */ }
  return validateDockerContextName(defaultDockerContext());
}

function inspectDockerInstallation(dockerPath, context, image) {
  const validContext = validateDockerContextName(context);
  const env = sanitizedToolEnv();
  const contextJson = execFileSync(dockerPath, ['--context', validContext, 'context', 'inspect', validContext], {
    encoding: 'utf8',
    timeout: 15000,
    env,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  const inspected = JSON.parse(contextJson)[0];
  const endpoint = inspected?.Endpoints?.docker?.Host || '';
  if (!isLocalDockerEndpoint(endpoint)) {
    throw new Error(`Docker context '${validContext}' must use a local unix:/// socket.`);
  }
  const imageId = execFileSync(dockerPath, ['--context', validContext, 'image', 'inspect', image, '--format', '{{.Id}}'], {
    encoding: 'utf8',
    timeout: 15000,
    env,
    stdio: ['ignore', 'pipe', 'pipe'],
  }).trim();
  if (!/^sha256:[a-f0-9]{64}$/.test(imageId)) {
    throw new Error('Build and verify the development image first.');
  }
  return { endpoint, imageId };
}

function copyTreeFilteredSync(sourceDir, targetDir, { skipDirs = new Set() } = {}) {
  const rootStat = fs.lstatSync(sourceDir);
  if (rootStat.isSymbolicLink() || !rootStat.isDirectory()) {
    throw new Error(`Refusing symbolic link or non-directory runtime source root: ${sourceDir}`);
  }
  fs.mkdirSync(targetDir, { recursive: true, mode: 0o700 });
  for (const entry of fs.readdirSync(sourceDir, { withFileTypes: true })) {
    if (entry.name === 'node_modules' || entry.name === '__pycache__' || entry.name.startsWith('.')) continue;
    if (entry.isDirectory() && skipDirs.has(entry.name)) continue;
    if (entry.isFile() && entry.name.endsWith('.pyc')) continue;
    const src = path.join(sourceDir, entry.name);
    const dst = path.join(targetDir, entry.name);
    if (entry.isSymbolicLink()) throw new Error(`Refusing symbolic link in runtime source tree: ${src}`);
    if (entry.isDirectory()) {
      copyTreeFilteredSync(src, dst, { skipDirs });
    } else if (entry.isFile()) {
      fs.copyFileSync(src, dst);
      fs.chmodSync(dst, 0o600);
    }
  }
}

function copyBundledNodeModulesSync(sourceDir, targetDir) {
  const rootStat = fs.lstatSync(sourceDir);
  if (rootStat.isSymbolicLink() || !rootStat.isDirectory()) {
    throw new Error(`Refusing symbolic link or non-directory bundled node_modules root: ${sourceDir}`);
  }
  fs.mkdirSync(targetDir, { recursive: true, mode: 0o700 });
  for (const entry of fs.readdirSync(sourceDir, { withFileTypes: true })) {
    if (entry.name === '__pycache__' || entry.name === '.bin') continue;
    const src = path.join(sourceDir, entry.name);
    const dst = path.join(targetDir, entry.name);
    if (entry.isSymbolicLink()) {
      throw new Error(`Refusing symbolic link in bundled dependencies: ${src}`);
    }
    if (entry.isDirectory()) {
      copyBundledNodeModulesSync(src, dst);
    } else if (entry.isFile()) {
      if (entry.name.toLowerCase().endsWith('.pyc')) continue;
      fs.copyFileSync(src, dst);
      fs.chmodSync(dst, 0o600);
    }
  }
}

function parseStrictBooleanFlag(name, raw) {
  if (raw === undefined) return undefined;
  if (raw === 'true') return true;
  if (raw === 'false') return false;
  throw new Error(`Expected --${name} true or false.`);
}

function validateConfiguredOrigin(rawOrigin, { requireHttps = false } = {}) {
  if (typeof rawOrigin !== 'string' || !rawOrigin.trim() || /\s/.test(rawOrigin)) {
    throw new Error('Configured --origin must be a valid URL without whitespace.');
  }
  let parsed;
  try {
    parsed = new URL(rawOrigin);
  } catch {
    throw new Error(`Invalid --origin URL: ${rawOrigin}`);
  }
  if (requireHttps && parsed.protocol !== 'https:') {
    throw new Error('Remote profile requires an https:// --origin URL.');
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error(`Unsupported --origin URL protocol: ${parsed.protocol}`);
  }
  return rawOrigin;
}

async function resolveProfileSelection(sourceRoot, profile) {
  const { pathToFileURL } = await import('node:url');
  const sharedPath = path.join(sourceRoot, 'packages', 'shared', 'src', 'index.mjs');
  const manifestPath = path.join(sourceRoot, 'components.manifest.json');
  const { OFFICIAL_PROFILES, resolveProfileClosure, validateComponentsManifest } = await import(pathToFileURL(sharedPath).href);
  if (!OFFICIAL_PROFILES.includes(profile)) {
    throw new Error(`Unknown component profile "${profile}". Expected one of: ${OFFICIAL_PROFILES.join(', ')}`);
  }
  const st = fs.lstatSync(manifestPath);
  if (st.isSymbolicLink() || !st.isFile()) {
    throw new Error(`Invalid components manifest file: ${manifestPath}`);
  }
  const manifest = validateComponentsManifest(JSON.parse(fs.readFileSync(manifestPath, 'utf8')));
  const closure = resolveProfileClosure(manifest, { profile });
  const componentIds = new Set(closure.componentIds);
  return {
    packageDirs: new Set(closure.components.map(c => c.packageDir)),
    componentIds,
    hasSandbox: componentIds.has('sandbox'),
    hasConsole: componentIds.has('console'),
  };
}

function profileHasComponent(config, runtimeRoot, componentId) {
  try {
    const rpmPath = path.join(runtimeRoot, 'rpm.json');
    const st = fs.lstatSync(rpmPath, { throwIfNoEntry: false });
    if (st?.isFile() && !st.isSymbolicLink()) {
      const rpm = JSON.parse(fs.readFileSync(rpmPath, 'utf8'));
      if (Array.isArray(rpm?.rootPlugins)) {
        return rpm.rootPlugins.some(entry => entry?.id === componentId);
      }
    }
  } catch {}
  if (config?.profile) {
    if (componentId === 'console') return config.profile === 'desktop' || config.profile === 'full';
    if (componentId === 'sandbox') return config.profile !== 'local-core';
  }
  return true;
}

async function generateWorkspaceRpmForRelease(sourceRoot, destination, { profile = null } = {}) {
  const { buildReleaseRpm } = await import('./generate-rpm.mjs');
  return buildReleaseRpm({ sourceRoot, destinationRoot: destination, ...(profile ? { profile } : {}) });
}

function collectReleaseHashes(releaseDir) {
  const hashes = {};
  const walk = dir => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (entry.name === 'node_modules' || entry.name === '__pycache__') continue;
      if (entry.isSymbolicLink()) {
        throw new Error(`Refusing symbolic link inside release directory: ${entry.name}`);
      }
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (entry.isFile() && !entry.name.toLowerCase().endsWith('.pyc')) {
        const rel = path.relative(releaseDir, full).split(path.sep).join('/');
        hashes[rel] = sha256FileSync(full);
      }
    }
  };
  walk(releaseDir);
  return hashes;
}

export function setupHost({
  stateDir = defaultStateDirectory(),
  roots,
  origin = 'https://bridge.example.test',
  secretBackend = 'auto',
} = {}) {
  if (process.platform === 'win32') throw new Error('Use Setup.ps1 on Windows hosts.');
  const resolvedState = path.resolve(stateDir);
  const configFile = path.join(resolvedState, 'config.json');
  if (fs.existsSync(configFile)) {
    throw new Error('Existing local configuration found; inspect it before changing it.');
  }
  const candidateRoots = Array.isArray(roots) && roots.length
    ? roots
    : typeof roots === 'string' && roots
      ? roots.split(',').map(v => v.trim()).filter(Boolean)
      : [path.join(os.homedir(), 'Projects')];
  if (!candidateRoots.length) throw new Error('At least one workspace root directory is required.');

  const allowedRoots = candidateRoots.map(candidate => {
    const resolved = fs.realpathSync(candidate);
    if (!fs.statSync(resolved).isDirectory()) throw new Error('Each allowed root must be a directory.');
    return resolved;
  });

  const { backend, stateDir: realState } = createSecrets(resolvedState, { backend: secretBackend });
  if (backend === 'posix-file') {
    console.error('Notice: Using 0600 file-based credential storage (posix-file) because no OS keyring session was selected.');
  }
  const sourceRoot = path.resolve(import.meta.dirname, '..');
  const config = {
    origin,
    roots: allowedRoots,
    defaultCwd: allowedRoots[0],
    allowExec: false,
    requireLocalApproval: true,
    sourceRoot,
    sandbox: { enabled: false },
  };
  writePrivateJsonSync(path.join(realState, 'config.json'), config);
  return {
    stateDir: realState,
    origin,
    roots: allowedRoots,
    secretBackend: backend,
    next: 'Run host-cli.mjs install with --workspace and --mode docker or --mode native before starting.',
  };
}

export async function installHardened({
  stateDir = defaultStateDirectory(),
  sourceDir = null,
  profile = undefined,
  origin = undefined,
  workspace,
  mode,
  extraWorkspaces = [],
  serviceNames,
  image,
  context,
  docker,
  proxy,
  allowOutbound,
  nodeRuntimeProvider = ensurePinnedNodeRuntime,
  dockerInspector = inspectDockerInstallation,
  unitDir = path.join(os.homedir(), '.config', 'systemd', 'user'),
  runSystemctl = (args, options) => execFileSync('systemctl', args, options),
  skipDependencyInstall = false,
} = {}) {
  if (process.platform === 'win32') throw new Error('Use Install-Hardened.ps1 on Windows hosts.');
  const sourceRoot = sourceDir ? path.resolve(sourceDir) : path.resolve(import.meta.dirname, '..');
  const srcRootStat = fs.lstatSync(sourceRoot);
  if (srcRootStat.isSymbolicLink() || !srcRootStat.isDirectory()) {
    throw new Error(`Install source root must be an ordinary non-linked directory: ${sourceRoot}`);
  }
  const bundleManifestFile = path.join(sourceRoot, 'bundle.manifest.json');
  let bundleMeta = null;
  const bundleMetaStat = fs.lstatSync(bundleManifestFile, { throwIfNoEntry: false });
  if (bundleMetaStat?.isSymbolicLink()) {
    throw new Error(`Refusing symbolic link at bundle.manifest.json: ${bundleManifestFile}`);
  }
  if (bundleMetaStat?.isFile()) {
    bundleMeta = JSON.parse(fs.readFileSync(bundleManifestFile, 'utf8'));
  }
  const requestedProfile = profile === undefined || profile === null || profile === '' ? null : String(profile).trim();
  if (requestedProfile && bundleMeta?.profile && bundleMeta.profile !== requestedProfile) {
    throw new Error(`Requested profile "${requestedProfile}" does not match bundle profile "${bundleMeta.profile}".`);
  }
  const effectiveProfile = requestedProfile ?? (bundleMeta?.profile ?? null);
  const bundledNmDir = path.join(sourceRoot, 'node_modules');
  const bundledNmStat = fs.lstatSync(bundledNmDir, { throwIfNoEntry: false });
  if (bundledNmStat?.isSymbolicLink() && bundleMeta?.includesNodeModules === true) {
    throw new Error(`Refusing symbolic link at bundled node_modules: ${bundledNmDir}`);
  }
  const bundledDeps = Boolean(bundleMeta?.includesNodeModules === true && bundledNmStat?.isDirectory());
  let profileSelection = null;
  if (effectiveProfile && fs.existsSync(path.join(sourceRoot, 'components.manifest.json'))) {
    profileSelection = await resolveProfileSelection(sourceRoot, effectiveProfile);
  } else if (effectiveProfile) {
    throw new Error(`Profile "${effectiveProfile}" requested, but components.manifest.json is missing under ${sourceRoot}.`);
  }
  const selectedPackageDirs = profileSelection?.packageDirs ?? null;
  const hasSandbox = profileSelection ? profileSelection.hasSandbox : true;
  const hasConsole = profileSelection ? profileSelection.hasConsole : true;
  if (origin !== undefined) {
    validateConfiguredOrigin(origin, { requireHttps: effectiveProfile === 'remote' });
  }
  const statePath = assertPrivateState(stateDir);
  const configFile = assertPrivateFile(path.join(statePath, 'config.json'));
  const previous = JSON.parse(fs.readFileSync(configFile, 'utf8'));
  const effectiveOrigin = origin ?? previous.origin;
  if (effectiveProfile === 'remote') {
    validateConfiguredOrigin(effectiveOrigin, { requireHttps: true });
  }
  const previousMode = protectedExecutionMode(previous);
  if (mode === undefined && previous.executionMode !== undefined && !previousMode) {
    throw new Error('Invalid active execution mode.');
  }
  if (!hasSandbox && mode === 'docker') {
    throw new Error(`Profile "${effectiveProfile}" excludes the 'sandbox' component and requires --mode native.`);
  }
  const executionMode = mode ?? (!hasSandbox ? 'native' : (previousMode ?? 'docker'));
  if (!['native', 'docker'].includes(executionMode)) throw new Error('Expected --mode docker or native.');
  if (executionMode === 'native' && (image !== undefined || context !== undefined || docker !== undefined || allowOutbound !== undefined)) {
    throw new Error('Docker image, context, CLI and network options apply only to Docker mode.');
  }
  if (executionMode === 'docker' && serviceNames !== undefined) throw new Error('Named services require native mode.');

  const supplied = workspace === undefined ? [] : [workspace].flat();
  if (!supplied.length && extraWorkspaces.length) throw new Error('Specify --workspace before adding extra workspaces.');
  const roots = supplied.length ? [...supplied, ...extraWorkspaces] : previousMode ? previous.roots : [];
  if (!Array.isArray(roots) || !roots.length) throw new Error('An explicit --workspace directory is required.');
  if (executionMode === 'docker' && roots.length !== 1) throw new Error('Docker mode requires one workspace.');
  const workspaceRoots = [...new Set(roots.map(candidate => {
    if (typeof candidate !== 'string' || !candidate.trim()) throw new Error('Workspace must be a directory.');
    const resolved = fs.realpathSync(candidate);
    if (!fs.statSync(resolved).isDirectory()) throw new Error('Workspace must be an existing directory.');
    if (beneath(statePath, resolved) || beneath(resolved, statePath)) throw new Error('Private runtime must not overlap the workspace.');
    if (resolved === path.parse(resolved).root || beneath(fs.realpathSync(os.homedir()), resolved)) {
      throw new Error('A workspace must exclude the home directory and filesystem root.');
    }
    return resolved;
  }))];
  if (executionMode === 'native' && workspaceRoots.length > 32) throw new Error('Native mode supports up to 32 workspace roots.');
  const workspacePath = workspaceRoots[0];
  const nativeServices = executionMode === 'native'
    ? normalizeNativeServices(serviceNames ?? (previousMode === 'native' ? previous.nativeServices : undefined))
    : [];
  assertConnectorStopped(statePath);
  assertPrivateFile(path.join(statePath, SECRET_META_FILE));
  clearNodeOverrides();
  let dockerPath, chosenContext, imageId;
  if (executionMode === 'docker') {
    const installed = previousMode === 'docker' ? previous.sandbox : {};
    dockerPath = findDockerExecutable(docker ?? installed.dockerPath);
    assertTrustedBinary(dockerPath, workspaceRoots);
    chosenContext = validateDockerContextName(resolveDockerContext(dockerPath, context ?? installed.context));
    ({ imageId } = dockerInspector(dockerPath, chosenContext, image ?? installed.image ?? 'loomward-dev:2026-10-28'));
  }
  const nodeRuntime = await nodeRuntimeProvider({ stateDir: statePath, workspace: workspacePath, proxy });
  if (workspaceRoots.some(root => beneath(nodeRuntime.nodeRoot, root) || beneath(root, nodeRuntime.nodeRoot))) {
    throw new Error('A workspace must exclude the private Node runtime directory.');
  }
  const pnpmCli = path.join(sourceRoot, 'node_modules', 'pnpm', 'bin', 'pnpm.mjs');
  if (!skipDependencyInstall && !bundledDeps && !fs.existsSync(pnpmCli)) {
    throw new Error('Run pnpm install in the reviewed checkout before installing the runtime.');
  }

  const stamp = new Date().toISOString().replace(/[-:]/g, '').replace(/\..+$/, '').replace('T', '-');
  const release = `runtime-${stamp}-${crypto.randomUUID().replaceAll('-', '').slice(0, 8)}`;
  const destination = path.join(statePath, release);
  fs.mkdirSync(destination, { mode: 0o700 });
  for (const folder of ['local', 'scripts']) {
    copyTreeFilteredSync(path.join(sourceRoot, folder), path.join(destination, folder));
  }
  for (const folder of ['packages', 'plugins']) {
    const srcFolder = path.join(sourceRoot, folder);
    if (!fs.existsSync(srcFolder)) continue;
    if (!selectedPackageDirs) {
      copyTreeFilteredSync(srcFolder, path.join(destination, folder), { skipDirs: new Set(['test']) });
      continue;
    }
    const dirStat = fs.lstatSync(srcFolder);
    if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
      throw new Error(`Refusing symbolic link or non-directory runtime root: ${srcFolder}`);
    }
    const dstFolder = path.join(destination, folder);
    fs.mkdirSync(dstFolder, { recursive: true, mode: 0o700 });
    for (const entry of fs.readdirSync(srcFolder, { withFileTypes: true })) {
      if (entry.isSymbolicLink()) {
        throw new Error(`Refusing symbolic link under ${folder}/: ${entry.name}`);
      }
      if (!entry.isDirectory()) continue;
      const relPkgDir = `${folder}/${entry.name}`;
      if (!selectedPackageDirs.has(relPkgDir)) continue;
      copyTreeFilteredSync(path.join(srcFolder, entry.name), path.join(dstFolder, entry.name), { skipDirs: new Set(['test']) });
    }
  }
  for (const file of ['package.json', 'pnpm-lock.yaml', 'pnpm-workspace.yaml', 'components.manifest.json']) {
    const src = path.join(sourceRoot, file);
    if (!fs.existsSync(src)) continue;
    if (fs.lstatSync(src).isSymbolicLink()) {
      throw new Error(`Refusing symbolic link in runtime manifest: ${src}`);
    }
    const dst = path.join(destination, file);
    fs.copyFileSync(src, dst);
    fs.chmodSync(dst, 0o600);
  }

  if (!skipDependencyInstall) {
    if (bundledDeps) {
      copyBundledNodeModulesSync(bundledNmDir, path.join(destination, 'node_modules'));
    } else {
      const installEnv = sanitizedToolEnv();
      installEnv.PATH = `${path.dirname(nodeRuntime.nodePath)}${path.delimiter}${installEnv.PATH || ''}`;
      execFileSync(nodeRuntime.nodePath, [pnpmCli, 'install', '--frozen-lockfile', '--prod', '--ignore-scripts'], {
        cwd: destination,
        env: installEnv,
        timeout: 180000,
        stdio: 'inherit',
      });
    }
  }

  let rpmManifestHash = null;
  if (fs.existsSync(path.join(destination, 'packages', 'shared', 'src', 'index.mjs'))) {
    const frozenRpm = await generateWorkspaceRpmForRelease(sourceRoot, destination, { profile: effectiveProfile });
    if (!/^sha256:[a-f0-9]{64}$/.test(frozenRpm?.manifestHash || '')) {
      throw new Error('Protected runtime RPM manifest generation failed.');
    }
    writePrivateJsonSync(path.join(destination, 'rpm.json'), frozenRpm);
    rpmManifestHash = frozenRpm.manifestHash;
  }

  const oldConfig = JSON.parse(fs.readFileSync(assertPrivateFile(configFile), 'utf8'));
  if (oldConfig.sourceRoot !== previous.sourceRoot || protectedExecutionMode(oldConfig) !== previousMode) {
    throw new Error('Active installation changed during preparation. Retry with the current configuration.');
  }
  assertConnectorStopped(statePath);
  fs.copyFileSync(configFile, path.join(statePath, `config-before-${release}.json`));
  fs.chmodSync(path.join(statePath, `config-before-${release}.json`), 0o600);

  const outgoing = executionMode === 'docker' && (allowOutbound ?? (previousMode !== 'docker' || oldConfig.sandbox?.allowOutbound === true));
  const nativeExec = nativeServices.length > 0 && (previousMode !== 'native' || !oldConfig.nativeServices?.length || oldConfig.allowExec === true);
  const { profile: _staleProfile, ...restOldConfig } = oldConfig;
  const nextConfig = {
    ...restOldConfig,
    ...(origin !== undefined ? { origin } : {}),
    executionMode,
    roots: workspaceRoots,
    defaultCwd: workspacePath,
    nativeServices,
    allowExec: executionMode === 'native' ? nativeExec : previousMode !== 'docker' || oldConfig.allowExec === true,
    sourceRoot: destination,
    nodePath: nodeRuntime.nodePath,
    nodeRoot: nodeRuntime.nodeRoot,
    nodeSha256: nodeRuntime.nodeSha256,
    ...(effectiveProfile ? { profile: effectiveProfile } : {}),
    requireLocalApproval: true,
    sandbox: executionMode === 'native' ? { enabled: false } : {
      enabled: true,
      image: imageId,
      dockerPath,
      context: chosenContext,
      allowOutbound: Boolean(outgoing),
    },
  };
  assertConfigOutsideWorkspace(capabilityFilePath(statePath), workspaceRoots);
  assertConfigOutsideWorkspace(webuiAuthFilePath(statePath), workspaceRoots);
  assertConfigOutsideWorkspace(mcpServersFilePath(statePath), workspaceRoots);
  if ((executionMode === 'docker' || nativeExec) && !fs.existsSync(capabilityFilePath(statePath))) {
    writeCapabilitiesSync(
      statePath,
      { fileRead: true, fileWrite: true, allowExec: nextConfig.allowExec },
      { configAllowExec: nextConfig.allowExec, requirePrivateState: true, workspaceRoots },
    );
  }

  const launcher = path.join(destination, 'scripts', 'launch-active.mjs');
  const wrapperPairs = [
    ['start', 'start'],
    ['stop', 'stop'],
    ['status', 'status'],
    ['approve', 'approve'],
    ['password', 'password'],
    ['run-service', 'run'],
    ...(hasConsole ? [['webui', 'webui'], ['webui-auth', 'webui-auth']] : []),
    ['service', 'service'],
  ];
  for (const [wrapperName, action] of wrapperPairs) {
    const script = [
      '#!/bin/sh',
      'set -eu',
      'unset NODE_OPTIONS NODE_PATH NODE_TLS_REJECT_UNAUTHORIZED NODE_EXTRA_CA_CERTS NODE_USE_ENV_PROXY ELECTRON_RUN_AS_NODE LD_PRELOAD LD_LIBRARY_PATH DYLD_INSERT_LIBRARIES DYLD_LIBRARY_PATH DYLD_FRAMEWORK_PATH',
      `exec ${shellQuote(nodeRuntime.nodePath)} ${shellQuote(launcher)} ${shellQuote(statePath)} ${action} "$@"`,
      '',
    ].join('\n');
    writeExecutableWrapperSync(path.join(statePath, wrapperName), script);
  }

  const manifest = {
    installedAt: new Date().toISOString(),
    runtime: destination,
    executionMode,
    workspace: workspacePath,
    roots: workspaceRoots,
    image: imageId,
    ...(effectiveProfile ? { profile: effectiveProfile } : {}),
    ...(rpmManifestHash ? { rpmManifestHash } : {}),
    sha256: collectReleaseHashes(destination),
  };
  const manifestPath = path.join(statePath, 'installation.json');
  // Preserve the active manifest for installations predating per-release records.
  if (oldConfig.sourceRoot && path.dirname(oldConfig.sourceRoot) === statePath &&
      /^runtime-\d{8}-\d{6}-[a-f0-9]{8}$/.test(path.basename(oldConfig.sourceRoot))) {
    const previous = oldConfig.sourceRoot + '.installation.json';
    if (!fs.existsSync(previous)) {
      const legacy = JSON.parse(fs.readFileSync(assertPrivateFile(manifestPath), 'utf8'));
      if (legacy.runtime !== oldConfig.sourceRoot) throw new Error('Active installation manifest mismatch.');
      writePrivateJsonSync(previous, legacy);
    }
  }
  writePrivateJsonSync(destination + '.installation.json', manifest);
  assertConnectorStopped(statePath);
  const unitChanges = process.platform === 'linux'
    ? installedServiceModeChanges(statePath, unitDir, executionMode, { hasConsole })
    : [];
  const reload = () => runSystemctl(['--user', 'daemon-reload'], { stdio: 'inherit', timeout: 15000, env: sanitizedToolEnv() });
  const previousManifestText = fs.lstatSync(manifestPath, { throwIfNoEntry: false })?.isFile()
    ? fs.readFileSync(manifestPath, 'utf8')
    : null;
  const written = [];
  let wroteManifest = false;
  try {
    for (const unit of unitChanges) {
      writePrivateTextFileSync(unit.file, unit.next, unit.permissions);
      written.push(unit);
    }
    if (written.length) reload();
    writePrivateJsonSync(manifestPath, manifest);
    wroteManifest = true;
    writePrivateJsonSync(configFile, nextConfig);
  } catch (error) {
    if (wroteManifest) {
      try {
        if (previousManifestText !== null) writePrivateTextFileSync(manifestPath, previousManifestText, 0o600);
        else fs.rmSync(manifestPath, { force: true });
      } catch {}
    }
    for (const unit of written) {
      try { writePrivateTextFileSync(unit.file, unit.before, unit.permissions); } catch {}
    }
    if (written.length) {
      try { reload(); } catch {}
    }
    throw error;
  }
  if (!hasConsole) {
    for (const staleWrapper of ['webui', 'webui-auth']) {
      fs.rmSync(path.join(statePath, staleWrapper), { force: true });
    }
    if (process.platform === 'linux') {
      const webuiUnitPath = path.join(unitDir, 'agentdock-webui.service');
      const webuiUnitStat = fs.lstatSync(webuiUnitPath, { throwIfNoEntry: false });
      if (webuiUnitStat?.isFile() && !webuiUnitStat.isSymbolicLink()) {
        try {
          runSystemctl(['--user', 'disable', '--now', 'agentdock-webui.service'], {
            stdio: 'ignore',
            timeout: 15000,
            env: sanitizedToolEnv(),
          });
        } catch {}
        fs.rmSync(webuiUnitPath, { force: true });
        try { reload(); } catch {}
      }
    }
  }
  return {
    runtime: destination,
    executionMode,
    workspace: workspacePath,
    roots: workspaceRoots,
    image: imageId,
    context: chosenContext,
    allowOutbound: Boolean(outgoing),
    ...(effectiveProfile ? { profile: effectiveProfile } : {}),
    ...(rpmManifestHash ? { rpmManifestHash } : {}),
    started: false,
  };
}

function readTrustedConfig(stateDir, runtimeRoot) {
  const realState = assertPrivateState(stateDir);
  const configFile = assertPrivateFile(path.join(realState, 'config.json'));
  const config = JSON.parse(fs.readFileSync(configFile, 'utf8'));
  if (!protectedExecutionMode(config)) {
    throw new Error('Install the hardened runtime and local approval policy first.');
  }
  if (path.resolve(config.sourceRoot || '') !== path.resolve(runtimeRoot)) {
    throw new Error('Start using the protected launcher inside ~/.agentdock-bridge.');
  }
  assertPinnedNode(config, realState);
  return { realState, config };
}

function saveProcessRecordSync(filePath, pid, source) {
  const identity = getProcessIdentity(pid);
  if (!identity) throw new Error(`Cannot capture process identity for PID ${pid}.`);
  writePrivateJsonSync(filePath, {
    pid: identity.pid,
    startTime: identity.startTime,
    executable: identity.executable,
    source,
  });
}

async function probeSocketActive(sockPath) {
  return new Promise(resolve => {
    const client = net.createConnection(sockPath);
    const done = value => {
      client.destroy();
      resolve(value);
    };
    client.setTimeout(500, () => done(false));
    client.once('connect', () => done(true));
    client.once('error', () => done(false));
  });
}

function acquireFileLockSync(lockPath) {
  for (let attempt = 0; attempt < 20; attempt++) {
    try {
      const fd = fs.openSync(lockPath, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | (fs.constants.O_NOFOLLOW || 0), 0o600);
      try { fs.writeFileSync(fd, JSON.stringify({ pid: process.pid, time: Date.now() }), 'utf8'); } finally { fs.closeSync(fd); }
      return () => { fs.rmSync(lockPath, { force: true }); };
    } catch (error) {
      if (error.code !== 'EEXIST') throw error;
      let stale = false;
      try {
        const info = JSON.parse(fs.readFileSync(lockPath, 'utf8'));
        let alive = false;
        if (Number.isSafeInteger(info?.pid) && info.pid > 0) {
          try { process.kill(info.pid, 0); alive = true; } catch (killErr) { alive = killErr.code === 'EPERM'; }
        }
        if (!alive || Date.now() - Number(info?.time || 0) > 15000) stale = true;
      } catch {
        const st = fs.lstatSync(lockPath, { throwIfNoEntry: false });
        if (!st || Date.now() - st.mtimeMs > 15000) stale = true;
      }
      if (stale) {
        fs.rmSync(lockPath, { force: true });
        continue;
      }
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 50);
    }
  }
  return null;
}

async function acquireSupervisorSocket(sockPath, supervisorFile, selfPath, lockPath) {
  const releaseLock = acquireFileLockSync(lockPath);
  if (!releaseLock) return null;
  const server = net.createServer();
  const tryListen = () => new Promise((resolve, reject) => {
    const onError = err => {
      if (err?.code === 'ENAMETOOLONG' || err?.code === 'EINVAL') {
        reject(new Error(`Supervisor socket path is too long for this OS (${sockPath.length} bytes). Pass a shorter --state-dir path.`));
      } else {
        reject(err);
      }
    };
    server.once('error', onError);
    try {
      server.listen(sockPath, () => {
        server.removeListener('error', onError);
        resolve();
      });
    } catch (err) {
      server.removeListener('error', onError);
      onError(err);
    }
  });
  try {
    try {
      await tryListen();
    } catch (error) {
      if (error.code !== 'EADDRINUSE') throw error;
      const active = await probeSocketActive(sockPath);
      if (active || findOwnedProcess(supervisorFile, selfPath)) {
        server.close();
        return null;
      }
      fs.rmSync(sockPath, { force: true });
      await tryListen();
    }
    fs.chmodSync(sockPath, 0o600);
    return server;
  } finally {
    releaseLock();
  }
}

export async function runSupervisor({ stateDir = defaultStateDirectory() } = {}) {
  const runtimeRoot = path.resolve(import.meta.dirname, '..');
  const selfPath = path.resolve(import.meta.filename);
  const { realState, config } = readTrustedConfig(stateDir, runtimeRoot);
  clearNodeOverrides();

  const supervisorFile = path.join(realState, 'supervisor.json');
  const childFile = path.join(realState, 'connector-process.json');
  const stopFile = path.join(realState, 'stop.request');
  const sockPath = path.join(realState, 'supervisor.sock');
  const lockPath = path.join(realState, 'supervisor.lock');
  const connectorLog = path.join(realState, 'connector.log');
  const connectorScript = path.join(runtimeRoot, 'local', 'connector.mjs');

  const recordSupervisorLog = (event, fields = {}) => {
    try {
      fs.appendFileSync(connectorLog, JSON.stringify({ time: new Date().toISOString(), event, ...fields }) + '\n', { mode: 0o600 });
    } catch {}
  };

  const lockServer = await acquireSupervisorSocket(sockPath, supervisorFile, selfPath, lockPath);
  if (!lockServer) return { started: false, reason: 'already_running' };

  let stopping = false;
  let activeChild = null;
  let quickFailures = 0;
  let lastSpawnAt = 0;
  let nextRestartAt = 0;
  const requestStop = () => {
    stopping = true;
    try { fs.writeFileSync(stopFile, 'stop', { mode: 0o600 }); } catch {}
  };
  process.on('SIGINT', requestStop);
  process.on('SIGTERM', requestStop);

  saveProcessRecordSync(supervisorFile, process.pid, selfPath);
  try {
    while (!stopping && !fs.existsSync(stopFile)) {
      if (!activeChild && !findOwnedProcess(childFile, connectorScript) && Date.now() >= nextRestartAt) {
        const latest = readTrustedConfig(realState, runtimeRoot).config;
        lastSpawnAt = Date.now();
        const child = spawn(latest.nodePath, [connectorScript, realState], {
          cwd: runtimeRoot,
          env: sanitizedToolEnv(),
          stdio: 'ignore',
        });
        activeChild = child;
        child.once('spawn', () => {
          if (child.pid) {
            try { saveProcessRecordSync(childFile, child.pid, connectorScript); } catch {}
          }
        });
        child.once('error', err => {
          if (activeChild === child) activeChild = null;
          quickFailures += 1;
          nextRestartAt = Date.now() + Math.min(30000, 1000 * 2 ** Math.min(quickFailures - 1, 5));
          recordSupervisorLog('connector_spawn_failed', { code: /^[A-Z0-9_]+$/.test(err?.code || '') ? err.code : 'SPAWN_ERROR' });
        });
        child.once('exit', (code, signal) => {
          if (activeChild === child) activeChild = null;
          const ranMs = Date.now() - lastSpawnAt;
          if (!stopping && !fs.existsSync(stopFile) && (ranMs < 10000 || (code !== 0 && code !== null))) {
            quickFailures = ranMs < 10000 ? quickFailures + 1 : 0;
            nextRestartAt = Date.now() + Math.min(30000, 1000 * 2 ** Math.min(quickFailures, 5));
            recordSupervisorLog('connector_exited', { code, signal: signal || null });
          } else {
            quickFailures = 0;
          }
        });
      }
      await new Promise(resolve => setTimeout(resolve, 1000));
    }
    const deadline = Date.now() + 12000;
    while (Date.now() < deadline && (activeChild || findOwnedProcess(childFile, connectorScript))) {
      await new Promise(resolve => setTimeout(resolve, 250));
    }
    const waitOwnedExit = (pid, expectedExe, timeoutMs) => new Promise(resolve => {
      const end = Date.now() + timeoutMs;
      const poll = () => {
        const cur = findOwnedProcess(childFile, connectorScript);
        if (!cur || cur.pid !== pid || cur.executable !== expectedExe) return resolve(true);
        if (Date.now() >= end) return resolve(false);
        setTimeout(poll, 100);
      };
      poll();
    });

    if (activeChild && activeChild.exitCode === null && activeChild.signalCode === null) {
      const waitExit = (child, ms) => new Promise(resolve => {
        if (child.exitCode !== null || child.signalCode !== null) return resolve(true);
        const timer = setTimeout(() => { child.removeListener('exit', onExit); resolve(false); }, ms);
        const onExit = () => { clearTimeout(timer); resolve(true); };
        child.once('exit', onExit);
      });
      try { activeChild.kill('SIGTERM'); } catch {}
      const exited = await waitExit(activeChild, 3000);
      if (!exited && activeChild.exitCode === null) {
        try { activeChild.kill('SIGKILL'); } catch {}
        await waitExit(activeChild, 1500);
      }
    } else if (!activeChild) {
      const orphan = findOwnedProcess(childFile, connectorScript);
      if (orphan) {
        try { process.kill(orphan.pid, 'SIGTERM'); } catch {}
        const exited = await waitOwnedExit(orphan.pid, orphan.executable, 3000);
        if (!exited) {
          const stillOwned = findOwnedProcess(childFile, connectorScript);
          if (stillOwned && stillOwned.pid === orphan.pid && stillOwned.executable === orphan.executable) {
            try { process.kill(stillOwned.pid, 'SIGKILL'); } catch {}
            await waitOwnedExit(stillOwned.pid, stillOwned.executable, 1500);
          }
        }
      }
    }
  } finally {
    if (!findOwnedProcess(childFile, connectorScript)) {
      fs.rmSync(childFile, { force: true });
    }
    await new Promise(resolve => lockServer.close(resolve));
    fs.rmSync(sockPath, { force: true });
    fs.rmSync(stopFile, { force: true });
    fs.rmSync(supervisorFile, { force: true });
  }
  return { stopped: true };
}

export function startConnector({ stateDir = defaultStateDirectory() } = {}) {
  const runtimeRoot = path.resolve(import.meta.dirname, '..');
  const selfPath = path.resolve(import.meta.filename);
  const { realState, config } = readTrustedConfig(stateDir, runtimeRoot);
  clearNodeOverrides();
  const supervisorFile = path.join(realState, 'supervisor.json');
  if (findOwnedProcess(supervisorFile, selfPath)) {
    return { alreadyRunning: true, message: 'Already running.' };
  }
  const stopFile = path.join(realState, 'stop.request');
  if (fs.existsSync(stopFile)) fs.rmSync(stopFile, { force: true });
  const child = spawn(config.nodePath, [selfPath, 'run', '--state-dir', realState], {
    cwd: runtimeRoot,
    env: sanitizedToolEnv(),
    detached: true,
    stdio: 'ignore',
  });
  child.unref();
  const settleDeadline = Date.now() + 1500;
  while (Date.now() < settleDeadline && !findOwnedProcess(supervisorFile, selfPath)) {
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 50);
  }
  return { alreadyRunning: false, pid: child.pid, message: 'Start requested. Run status to verify the public connection.' };
}

function expectedRuntimePaths(realState, fallbackRoot, fallbackSelf) {
  const configFile = path.join(realState, 'config.json');
  let root = fallbackRoot;
  if (fs.existsSync(configFile)) {
    try {
      assertPrivateFile(configFile);
      const config = JSON.parse(fs.readFileSync(configFile, 'utf8'));
      if (config?.sourceRoot && path.isAbsolute(config.sourceRoot)) {
        root = path.resolve(config.sourceRoot);
      }
    } catch { /* Fall back to current runtime root. */ }
  }
  return {
    supervisorSource: root === fallbackRoot ? fallbackSelf : path.join(root, 'scripts', 'host-cli.mjs'),
    connectorSource: path.join(root, 'local', 'connector.mjs'),
  };
}

export async function stopConnector({ stateDir = defaultStateDirectory() } = {}) {
  const runtimeRoot = path.resolve(import.meta.dirname, '..');
  const selfPath = path.resolve(import.meta.filename);
  const realState = assertPrivateState(stateDir);
  const { supervisorSource, connectorSource } = expectedRuntimePaths(realState, runtimeRoot, selfPath);
  const supervisorFile = path.join(realState, 'supervisor.json');
  const childFile = path.join(realState, 'connector-process.json');
  const stopFile = path.join(realState, 'stop.request');

  fs.writeFileSync(stopFile, 'stop', { mode: 0o600 });
  const deadline = Date.now() + 20000;
  while (Date.now() < deadline) {
    const sup = findOwnedProcess(supervisorFile, supervisorSource);
    const child = findOwnedProcess(childFile, connectorSource);
    if (!sup && !child) {
      fs.rmSync(stopFile, { force: true });
      return { stopped: true, message: 'Stopped this connector and its supervisor.' };
    }
    await new Promise(resolve => setTimeout(resolve, 250));
  }
  if (findOwnedProcess(supervisorFile, supervisorSource)) {
    throw new Error('Supervisor is still running. Inspect its status.');
  }
  if (findOwnedProcess(childFile, connectorSource)) {
    throw new Error('Connector is still stopping. Inspect its status before forcing termination.');
  }
  fs.rmSync(stopFile, { force: true });
  return { stopped: true, message: 'Stopped this connector and its supervisor.' };
}

export async function statusConnector({ stateDir = defaultStateDirectory(), probeHealth = true } = {}) {
  const runtimeRoot = path.resolve(import.meta.dirname, '..');
  const selfPath = path.resolve(import.meta.filename);
  const realState = assertPrivateState(stateDir);
  const { supervisorSource, connectorSource } = expectedRuntimePaths(realState, runtimeRoot, selfPath);
  const supervisorAlive = Boolean(findOwnedProcess(path.join(realState, 'supervisor.json'), supervisorSource));
  const connectorAlive = Boolean(findOwnedProcess(path.join(realState, 'connector-process.json'), connectorSource));
  const statusFile = path.join(realState, 'connector-status.json');
  let connectorStatus = null;
  if (fs.existsSync(statusFile)) {
    try { connectorStatus = JSON.parse(fs.readFileSync(statusFile, 'utf8')); } catch { connectorStatus = { corrupt: true }; }
  }
  const configFile = path.join(realState, 'config.json');
  let publicHealth = null;
  if (probeHealth && fs.existsSync(configFile)) {
    try {
      const config = JSON.parse(fs.readFileSync(configFile, 'utf8'));
      if (config.origin?.startsWith('https://')) publicHealth = await fetchHealth(config.origin, proxyCandidates(config.origin));
    } catch { publicHealth = { error: 'Invalid configuration.' }; }
  }
  return { supervisorAlive, connectorAlive, stateDirectory: realState, connectorStatus, publicHealth };
}

export function approveCommand({ stateDir = defaultStateDirectory() } = {}) {
  const runtimeRoot = path.resolve(import.meta.dirname, '..');
  const { realState, config } = readTrustedConfig(stateDir, runtimeRoot);
  clearNodeOverrides();
  execFileSync(config.nodePath, [path.join(runtimeRoot, 'local', 'approval-cli.mjs'), realState], {
    env: sanitizedToolEnv(),
    stdio: 'inherit',
  });
}

export async function showPassword({ stateDir = defaultStateDirectory() } = {}) {
  if (!process.stdin.isTTY || !process.stdout.isTTY) {
    throw new Error('Password display requires an interactive local terminal.');
  }
  const runtimeRoot = path.resolve(import.meta.dirname, '..');
  const realState = assertPrivateState(stateDir);
  const configFile = path.join(realState, 'config.json');
  let site = 'your bridge origin';
  if (fs.existsSync(configFile)) {
    const config = JSON.parse(fs.readFileSync(configFile, 'utf8'));
    if (config.sourceRoot && path.resolve(config.sourceRoot) !== path.resolve(runtimeRoot)) {
      throw new Error('Open password from the protected ~/.agentdock-bridge directory.');
    }
    site = config.origin || site;
  }
  const secrets = exportSecretsSync(realState);
  const prompt = readline.createInterface({ input: process.stdin, output: process.stdout });
  try {
    console.log(`${site} - login password (do not share):`);
    console.log(secrets.ownerPassword);
    await prompt.question('Press Enter to clear this password from the terminal...');
    process.stdout.write('\x1b[2A\x1b[0J');
  } finally {
    secrets.ownerPassword = undefined;
    secrets.ownerPasswordHash = undefined;
    secrets.bridgeToken = undefined;
    prompt.close();
  }
}

function escapeSystemdExecArg(value) {
  const str = String(value);
  if (/[\r\n\0]/.test(str)) {
    throw new Error('Systemd ExecStart arguments cannot contain newline or NUL characters.');
  }
  return `"${str
    .replaceAll('\\', '\\\\')
    .replaceAll('"', '\\"')
    .replaceAll('%', '%%')
    .replaceAll('$', () => '$$')}"`;
}

// Change only the installer-generated ExecStart for this installation. Unit overrides,
// enablement, the configured bind address and the port survive a backend switch.
function installedServiceModeChanges(stateDir, unitDir, targetMode, { hasConsole = true } = {}) {
  const changes = [];
  const targets = [['agentdock-bridge.service', 'bridgeUnit'], ...(hasConsole ? [['agentdock-webui.service', 'webuiUnit']] : [])];
  for (const [unitName, field] of targets) {
    const file = path.join(unitDir, unitName);
    const stat = fs.lstatSync(file, { throwIfNoEntry: false });
    if (!stat || !stat.isFile() || stat.size > 128 * 1024) continue;
    const before = fs.readFileSync(file, 'utf8');
    const line = before.match(/^ExecStart=.*$/m)?.[0];
    if (!line) continue;
    const port = Number(line.match(/--port (\d+)/)?.[1] || 18797);
    if (port < 1024 || port > 65535) continue;
    const previousMode = targetMode === 'native' ? 'docker' : 'native';
    for (const host of ['127.0.0.1', 'localhost', '::1']) {
      const command = executionMode => renderSystemdUnits({ stateDir, host, port, executionMode })[field].match(/^ExecStart=.*$/m)[0];
      if (command(previousMode) !== line) continue;
      assertWriteProtectedPath(file);
      changes.push({ file, before, next: before.replace(line, () => command(targetMode)), permissions: stat.mode & 0o777 });
      break;
    }
  }
  return changes;
}

export function renderSystemdUnits({ stateDir = defaultStateDirectory(), host = '127.0.0.1', port = 18797, executionMode = 'docker' } = {}) {
  if (/[\r\n\0]/.test(String(stateDir || ''))) {
    throw new Error('State directory path must not contain control newlines or NUL bytes.');
  }
  const resolvedState = path.resolve(stateDir);
  if (/[\r\n\0]/.test(resolvedState)) {
    throw new Error('State directory path must not contain control newlines or NUL bytes.');
  }
  if (!isLoopbackHost(host)) throw new Error('WebUI host must be a loopback address.');
  const portNum = Number(port);
  if (!Number.isInteger(portNum) || portNum < 1024 || portNum > 65535) {
    throw new Error('WebUI port must be an integer between 1024 and 65535.');
  }
  const runWrapper = path.join(resolvedState, 'run-service');
  const webuiWrapper = path.join(resolvedState, 'webui');
  const wrapWithDockerGroupFallback = cmd => executionMode === 'native' ? 'exec ' + cmd :
    `if [ -x /usr/bin/sg ] && ! { case " $(id -Gn) " in *" docker "*) true;; *) false;; esac; } && getent group docker 2>/dev/null | grep -qE "[:,]$(id -un)(,|$)"; then exec /usr/bin/sg docker -c ${shellQuote(`exec ${cmd}`)}; else exec ${cmd}; fi`;
  const bridgeExecScript = wrapWithDockerGroupFallback(shellQuote(runWrapper));
  const webuiCmd = `${shellQuote(webuiWrapper)} --host ${shellQuote(host)} --port ${portNum}`;
  const webuiExecScript = wrapWithDockerGroupFallback(webuiCmd);

  const bridgeUnit = [
    '[Unit]',
    'Description=LoomWard Local Connector',
    'After=network-online.target gnome-keyring-daemon.service dbus.service',
    'Wants=network-online.target',
    'StartLimitIntervalSec=0',
    '',
    '[Service]',
    'Type=simple',
    'Environment=DBUS_SESSION_BUS_ADDRESS=unix:path=%t/bus',
    `ExecStart=/bin/sh -c ${escapeSystemdExecArg(bridgeExecScript)}`,
    'Restart=on-failure',
    'RestartSec=10',
    'TimeoutStopSec=25',
    '',
    '[Install]',
    'WantedBy=default.target',
    '',
  ].join('\n');

  const webuiUnit = [
    '[Unit]',
    'Description=LoomWard Local Monitoring WebUI',
    'After=network-online.target',
    'Wants=network-online.target',
    'StartLimitIntervalSec=0',
    '',
    '[Service]',
    'Type=simple',
    'Environment=DBUS_SESSION_BUS_ADDRESS=unix:path=%t/bus',
    `ExecStart=/bin/sh -c ${escapeSystemdExecArg(webuiExecScript)}`,
    'Restart=on-failure',
    'RestartSec=5',
    'TimeoutStopSec=10',
    '',
    '[Install]',
    'WantedBy=default.target',
    '',
  ].join('\n');

  return { bridgeUnit, webuiUnit };
}

async function promptHiddenInput(label) {
  if (!process.stdin.isTTY || !process.stdout.isTTY) {
    throw new Error('Interactive local terminal (TTY) is required for WebUI credential setup.');
  }
  process.stdout.write(label);
  const wasRaw = Boolean(process.stdin.isRaw);
  process.stdin.setRawMode(true);
  process.stdin.resume();
  return new Promise((resolve, reject) => {
    const chars = [];
    const cleanup = () => {
      process.stdin.removeListener('data', onData);
      try { process.stdin.setRawMode(wasRaw); } catch {}
      process.stdin.pause();
      process.stdout.write('\n');
    };
    const onData = chunk => {
      const text = chunk.toString('utf8');
      for (const ch of text) {
        if (ch === '\r' || ch === '\n') {
          cleanup();
          resolve(chars.join(''));
          return;
        }
        if (ch === '\u0003') {
          cleanup();
          reject(new Error('Cancelled.'));
          return;
        }
        if (ch === '\u007f' || ch === '\b') {
          chars.pop();
          continue;
        }
        if (ch >= ' ' && ch !== '\u007f') {
          chars.push(ch);
        }
      }
    };
    process.stdin.on('data', onData);
  });
}

function resolveConfiguredWebUiPort(explicitPort, config, { allowZero = false } = {}) {
  const minPort = allowZero ? 0 : 1;
  if (explicitPort !== undefined && explicitPort !== null && explicitPort !== '') {
    const parsed = Number(explicitPort);
    if (!Number.isInteger(parsed) || parsed < minPort || parsed > 65535) {
      throw new Error('Invalid --port value.');
    }
    return parsed;
  }
  const configured = Number(config?.webuiPort);
  if (Number.isInteger(configured) && configured >= 1 && configured <= 65535) {
    return configured;
  }
  return 18797;
}

export async function manageWebUiAuth({
  action = 'status',
  stateDir = defaultStateDirectory(),
  port = undefined,
  credentialId = undefined,
} = {}) {
  const runtimeRoot = path.resolve(import.meta.dirname, '..');
  const { realState, config } = readTrustedConfig(stateDir, runtimeRoot);
  if (!profileHasComponent(config, runtimeRoot, 'console')) {
    throw new Error("WebUI requires the 'console' component in the active profile.");
  }
  const effectivePort = resolveConfiguredWebUiPort(port, config);
  const roots = Array.isArray(config.roots) && config.roots.length
    ? config.roots
    : loadWorkspaceRootsFromStateConfig(realState);
  assertConfigOutsideWorkspace(capabilityFilePath(realState), roots);
  assertConfigOutsideWorkspace(webuiAuthFilePath(realState), roots);

  if (action === 'status') {
    const auth = readWebUiAuthSync(realState, { workspaceRoots: roots });
    return {
      ...publicWebUiAuthSummary(auth),
      authFile: webuiAuthFilePath(realState),
      capabilitiesFile: capabilityFilePath(realState),
      outsideWorkspace: true,
    };
  }

  if (!process.stdin.isTTY || !process.stdout.isTTY) {
    throw new Error('Modifying WebUI credentials requires an interactive local terminal (TTY).');
  }

  if (action === 'init') {
    const ticket = issueSetupTicketSync(realState, { workspaceRoots: roots, requirePrivateState: true });
    const auth = readWebUiAuthSync(realState, { workspaceRoots: roots });
    console.log(`Open http://localhost:${effectivePort}/ in your browser.`);
    console.log(`Requirement: ${auth.hostPasskeySupported || auth.requirePasskey ? 'PassKey mandatory' : 'Strong password (or PassKey if browser supports it)'}`);
    console.log(`Single-use setup code (expires ${ticket.expiresAt}):`);
    console.log(ticket.setupToken);
    return { initializedTicket: true, expiresAt: ticket.expiresAt };
  }

  if (action === 'set-password') {
    const auth = readWebUiAuthSync(realState, { workspaceRoots: roots });
    if (auth.hostPasskeySupported || auth.hardwarePasskeyEnforced || auth.requirePasskey || auth.passkeys.length > 0) {
      throw new Error('This machine enforces PassKey authentication; run webui-auth init to enroll a PassKey instead.');
    }
    const first = await promptHiddenInput('New strong WebUI password (>=14 chars, upper+lower+digit+symbol): ');
    const strength = validateStrongPassword(first, { forbiddenTerms: [os.userInfo().username, os.hostname()] });
    if (!strength.valid) throw new Error(strength.reason);
    const second = await promptHiddenInput('Confirm WebUI password: ');
    if (first !== second) throw new Error('Passwords do not match.');
    const updated = setStrongPasswordSync(realState, {
      password: first,
      allowBypassTicket: true,
      workspaceRoots: roots,
      requirePrivateState: true,
    });
    return { configured: true, ...publicWebUiAuthSummary(updated) };
  }

  if (action === 'delete-passkey') {
    const id = typeof credentialId === 'string' ? credentialId.trim() : '';
    if (!id) throw new Error('Usage: webui-auth delete-passkey <credentialId>');
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
    let answer = '';
    try {
      answer = (await rl.question(`Type DELETE to remove PassKey ${id}: `)).trim();
    } finally {
      rl.close();
    }
    if (answer !== 'DELETE') throw new Error('PassKey removal cancelled.');
    const updated = deletePasskeySync(realState, {
      credentialId: id,
      workspaceRoots: roots,
      requirePrivateState: true,
    });
    return { deleted: true, ...publicWebUiAuthSummary(updated) };
  }

  if (action === 'reset') {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
    let answer = '';
    try {
      answer = (await rl.question('Type RESET to clear enrolled WebUI credentials and issue a fresh setup code: ')).trim();
    } finally {
      rl.close();
    }
    if (answer !== 'RESET') throw new Error('Reset cancelled.');
    const result = resetWebUiAuthSync(realState, { workspaceRoots: roots, requirePrivateState: true, issueTicket: true });
    console.log(`Open http://localhost:${effectivePort}/ in your browser.`);
    if (result.setupToken) {
      console.log(`Single-use setup code (expires ${result.expiresAt}):`);
      console.log(result.setupToken);
    }
    return { reset: true, hostPasskeySupported: result.hostPasskeySupported, expiresAt: result.expiresAt };
  }

  throw new Error('Usage: webui-auth <status|init|set-password|delete-passkey|reset>');
}

export async function runWebUi({
  stateDir = defaultStateDirectory(),
  host = '127.0.0.1',
  port = undefined,
} = {}) {
  const runtimeRoot = path.resolve(import.meta.dirname, '..');
  const { realState, config } = readTrustedConfig(stateDir, runtimeRoot);
  if (!profileHasComponent(config, runtimeRoot, 'console')) {
    throw new Error("WebUI requires the 'console' component in the active profile.");
  }
  clearNodeOverrides();
  const parsedPort = resolveConfiguredWebUiPort(port, config, { allowZero: true });
  const { startUnifiedConsole } = await import('../packages/console/src/server.mjs');
  const { createPluginSecretsStore } = await import('../packages/host/src/plugin-secrets.mjs');
  const server = await startUnifiedConsole({
    pluginSecretsAdmin: createPluginSecretsStore({ stateDir: realState, workspaceRoots: config.roots }).adminView,
    serviceController: defaultServiceController(realState),
    stateDir: realState,
    runtimeRoot,
    host,
    port: parsedPort,
    requirePrivateState: true,
  });
  const displayHost = host === '127.0.0.1' ? 'localhost' : host;
  console.log(`LoomWard Console listening on http://${displayHost}:${server.port} (${server.url})`);
  await new Promise(resolve => {
    const shutdown = () => {
      void server.close().finally(resolve);
    };
    process.once('SIGINT', shutdown);
    process.once('SIGTERM', shutdown);
  });
}

export function manageSystemdUserServices({
  action = 'status',
  stateDir = defaultStateDirectory(),
  host = '127.0.0.1',
  port = undefined,
  unitDir = path.join(os.homedir(), '.config', 'systemd', 'user'),
  runSystemctl = (args, opts) => execFileSync('systemctl', args, opts),
} = {}) {
  if (process.platform !== 'linux') {
    throw new Error('systemd user service management is only supported on Linux.');
  }
  const runtimeRoot = path.resolve(import.meta.dirname, '..');
  const { realState, config } = readTrustedConfig(stateDir, runtimeRoot);
  const hasConsole = profileHasComponent(config, runtimeRoot, 'console');
  const runWrapper = path.join(realState, 'run-service');
  const webuiWrapper = path.join(realState, 'webui');
  assertTrustedBinary(runWrapper);
  if (hasConsole) {
    assertTrustedBinary(webuiWrapper);
  }

  const bridgeUnitPath = path.join(unitDir, 'agentdock-bridge.service');
  const webuiUnitPath = path.join(unitDir, 'agentdock-webui.service');

  const sysEnv = sanitizedToolEnv();
  if (action === 'install' || action === 'enable') {
    const portNum = resolveConfiguredWebUiPort(port, config);
    const { bridgeUnit, webuiUnit } = renderSystemdUnits({ stateDir: realState, executionMode: protectedExecutionMode(config), host, port: portNum });
    fs.mkdirSync(unitDir, { recursive: true, mode: 0o755 });
    writePrivateTextFileSync(bridgeUnitPath, bridgeUnit, 0o644);
    if (hasConsole) {
      writePrivateTextFileSync(webuiUnitPath, webuiUnit, 0o644);
      writePrivateJsonSync(path.join(realState, 'config.json'), {
        ...config,
        webuiPort: portNum,
      });
    } else if (fs.existsSync(webuiUnitPath)) {
      try { runSystemctl(['--user', 'disable', '--now', 'agentdock-webui.service'], { stdio: 'ignore', timeout: 15000, env: sysEnv }); } catch {}
      fs.rmSync(webuiUnitPath, { force: true });
    }
    const targetUnits = hasConsole
      ? ['agentdock-webui.service', 'agentdock-bridge.service']
      : ['agentdock-bridge.service'];
    runSystemctl(['--user', 'daemon-reload'], { stdio: 'inherit', timeout: 15000, env: sysEnv });
    runSystemctl(['--user', 'enable', '--now', ...targetUnits], {
      stdio: 'inherit',
      timeout: 30000,
      env: sysEnv,
    });
    return {
      installed: true,
      ...(hasConsole ? { webuiPort: portNum } : {}),
      units: hasConsole ? [bridgeUnitPath, webuiUnitPath] : [bridgeUnitPath],
      ...(hasConsole ? { webuiUrl: `http://${host === '127.0.0.1' ? 'localhost' : host}:${portNum}` } : { webuiExcludedByProfile: true }),
    };
  }

  if (['start', 'stop', 'restart', 'disable'].includes(action)) {
    const includeWebuiUnit = hasConsole || ((action === 'stop' || action === 'disable') && fs.existsSync(webuiUnitPath));
    const units = includeWebuiUnit
      ? ['agentdock-webui.service', 'agentdock-bridge.service']
      : ['agentdock-bridge.service'];
    const args = action === 'disable'
      ? ['--user', 'disable', '--now', ...units]
      : ['--user', action, ...units];
    runSystemctl(args, { stdio: 'inherit', timeout: 30000, env: sysEnv });
    return { action, ok: true };
  }

  if (action === 'status') {
    const query = unit => {
      const read = verb => {
        try {
          return runSystemctl(['--user', verb, unit], {
            encoding: 'utf8',
            timeout: 5000,
            env: sysEnv,
            stdio: ['ignore', 'pipe', 'pipe'],
          }).trim();
        } catch (err) {
          return String(err?.stdout || '').trim() || 'inactive';
        }
      };
      return { enabled: read('is-enabled'), active: read('is-active') };
    };
    return {
      bridge: query('agentdock-bridge.service'),
      ...(hasConsole || fs.existsSync(webuiUnitPath) ? { webui: query('agentdock-webui.service') } : {}),
    };
  }

  throw new Error('Usage: service <install|enable|disable|start|stop|restart|status>');
}

async function main() {
  const { command, flags, positionals } = parseCliArgs(process.argv.slice(2));
  if (process.platform === 'win32' && command !== 'webui' && command !== 'webui-auth') {
    throw new Error('Use the PowerShell scripts in scripts/*.ps1 on Windows hosts.');
  }
  const stateDir = path.resolve(flags['state-dir'] || defaultStateDirectory());
  switch (command) {
    case 'setup': {
      const result = setupHost({
        stateDir,
        roots: flags.roots,
        origin: flags.origin,
        secretBackend: flags['secret-backend'] || 'auto',
      });
      console.log(JSON.stringify(result, null, 2));
      break;
    }
    case 'install': {
      if (flags['clear-services'] !== undefined && flags['clear-services'] !== 'true') throw new Error('--clear-services takes no value.');
      if (flags['clear-services'] && flags['service-name']) throw new Error('Choose --clear-services or --service-name.');
      const result = await installHardened({
        stateDir,
        sourceDir: flags['source-dir'],
        profile: flags.profile,
        origin: flags.origin,
        workspace: flags.workspace,
        mode: flags.mode,
        extraWorkspaces: flags['extra-workspace'],
        serviceNames: flags['clear-services'] === 'true' ? [] : flags['service-name'],
        image: flags.image,
        context: flags.context,
        docker: flags.docker,
        proxy: flags.proxy,
        allowOutbound: parseStrictBooleanFlag('allow-outbound', flags['allow-outbound']),
      });
      console.log(JSON.stringify(result, null, 2));
      break;
    }
    case 'start': {
      console.log(startConnector({ stateDir }).message);
      break;
    }
    case 'stop': {
      console.log((await stopConnector({ stateDir })).message);
      break;
    }
    case 'status': {
      console.log(JSON.stringify(await statusConnector({ stateDir }), null, 2));
      break;
    }
    case 'run': {
      await runSupervisor({ stateDir });
      break;
    }
    case 'webui': {
      await runWebUi({
        stateDir,
        host: flags.host || '127.0.0.1',
        port: flags.port !== undefined ? Number(flags.port) : undefined,
      });
      break;
    }
    case 'webui-auth': {
      const action = positionals[0] || 'status';
      const outcome = await manageWebUiAuth({
        action,
        stateDir,
        port: flags.port !== undefined ? Number(flags.port) : undefined,
        credentialId: flags.id || positionals[1],
      });
      if (action === 'status' || action === 'set-password' || action === 'delete-passkey') {
        console.log(JSON.stringify(outcome, null, 2));
      }
      break;
    }
    case 'service': {
      const action = positionals[0] || 'status';
      const outcome = manageSystemdUserServices({
        action,
        stateDir,
        host: flags.host || '127.0.0.1',
        port: flags.port !== undefined ? Number(flags.port) : undefined,
      });
      console.log(JSON.stringify(outcome, null, 2));
      break;
    }
    case 'approve': {
      approveCommand({ stateDir });
      break;
    }
    case 'password': {
      await showPassword({ stateDir });
      break;
    }
    case 'upload-secrets': {
      const realState = assertPrivateState(stateDir);
      uploadSecretsSync(realState, { wranglerPath: flags.wrangler, wranglerConfig: flags['wrangler-config'] });
      console.log('Secrets uploaded to Cloudflare Worker.');
      break;
    }
    case 'rotate-secrets': {
      const realState = assertPrivateState(stateDir);
      const outcome = rotateSecretsSync(realState, { wranglerPath: flags.wrangler, wranglerConfig: flags['wrangler-config'] });
      console.log(JSON.stringify(outcome));
      break;
    }
    default: {
      console.error('Usage: node scripts/host-cli.mjs <setup|install|start|stop|status|webui|webui-auth|service|approve|password|upload-secrets|rotate-secrets> [options]');
      process.exitCode = 1;
    }
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(import.meta.filename)) {
  main().catch(error => {
    console.error(error?.message || 'Host command failed.');
    process.exitCode = 1;
  });
}
