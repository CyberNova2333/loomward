// SPDX-License-Identifier: AGPL-3.0-only
// This file is part of LoomWard (织盾) and is licensed under GNU AGPLv3 with Additional Terms (see LICENSE and LICENSE-ADDITIONAL_TERMS-zh-CN.md; ref: LICENSE-ADDITIONAL_TERMS-en.md).
// Full release-tree SHA-256 verification against installation.json and pure post-quantum ML-DSA/SLH-DSA canonical manifest signatures.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { canonical } from './canonical.mjs';
import { assertPrivateFile, assertPrivateState, sha256FileSync } from './host-safety.mjs';

const MAX_INSTALL_MANIFEST_BYTES = 8 * 1024 * 1024;
const HEX_SHA256_RE = /^[a-f0-9]{64}$/;

export const ALLOWED_PQ_SIGN_ALGORITHMS = Object.freeze([
  'ml-dsa-65',
  'ml-dsa-87',
  'slh-dsa-sha2-128f',
  'slh-dsa-shake-128f',
]);
const PQ_ALG_SET = new Set(ALLOWED_PQ_SIGN_ALGORITHMS);

function assertAllowedPqAlgorithm(algorithm) {
  if (typeof algorithm !== 'string' || !PQ_ALG_SET.has(algorithm)) {
    throw new TypeError(
      `Unsupported signing algorithm "${String(algorithm)}": only PQ signatures (${ALLOWED_PQ_SIGN_ALGORITHMS.join(', ')}) are permitted.`,
    );
  }
  return algorithm;
}

export function signCanonicalPq(payload, privateKey, { algorithm = 'ml-dsa-65' } = {}) {
  const alg = assertAllowedPqAlgorithm(algorithm);
  if (payload === undefined) throw new TypeError('Cannot sign undefined payload.');
  const keyObj = typeof privateKey === 'string' || Buffer.isBuffer(privateKey)
    ? crypto.createPrivateKey(privateKey)
    : privateKey;
  if (!keyObj || typeof keyObj !== 'object' || keyObj.type !== 'private') {
    throw new TypeError('Expected a valid private KeyObject or PEM for PQ signing.');
  }
  if (!PQ_ALG_SET.has(keyObj.asymmetricKeyType) || keyObj.asymmetricKeyType !== alg) {
    throw new TypeError(
      `Private key algorithm "${String(keyObj.asymmetricKeyType)}" does not match required PQ algorithm "${alg}".`,
    );
  }
  const encoded = Buffer.from(typeof payload === 'string' ? payload : canonical(payload), 'utf8');
  const signature = crypto.sign(null, encoded, keyObj).toString('base64');
  return Object.freeze({ algorithm: alg, signature });
}

export function verifyCanonicalPq(payload, signatureEnvelope, publicKey) {
  if (payload === undefined) throw new TypeError('Cannot verify undefined payload.');
  if (!signatureEnvelope || typeof signatureEnvelope !== 'object' || Array.isArray(signatureEnvelope)) {
    throw new TypeError('Signature envelope must be an object with algorithm and base64 signature.');
  }
  const alg = assertAllowedPqAlgorithm(signatureEnvelope.algorithm);
  if (typeof signatureEnvelope.signature !== 'string' || !signatureEnvelope.signature.length) {
    return false;
  }
  const keyObj = typeof publicKey === 'string' || Buffer.isBuffer(publicKey)
    ? crypto.createPublicKey(publicKey)
    : publicKey;
  if (!keyObj || typeof keyObj !== 'object' || (keyObj.type !== 'public' && keyObj.type !== 'private')) {
    throw new TypeError('Expected a valid public KeyObject or PEM for PQ verification.');
  }
  if (!PQ_ALG_SET.has(keyObj.asymmetricKeyType) || keyObj.asymmetricKeyType !== alg) {
    throw new TypeError(
      `Public key algorithm "${String(keyObj.asymmetricKeyType)}" does not match envelope algorithm "${alg}".`,
    );
  }
  const encoded = Buffer.from(typeof payload === 'string' ? payload : canonical(payload), 'utf8');
  let sigBytes;
  try {
    sigBytes = Buffer.from(signatureEnvelope.signature, 'base64');
  } catch {
    return false;
  }
  if (!sigBytes.length) return false;
  try {
    return crypto.verify(null, encoded, keyObj, sigBytes);
  } catch {
    return false;
  }
}

function readBoundedRegularJsonSync(filePath, { requirePrivate = true, maxBytes = MAX_INSTALL_MANIFEST_BYTES } = {}) {
  if (requirePrivate) {
    assertPrivateFile(filePath);
  }
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0) | (fs.constants.O_NONBLOCK || 0);
  const fd = fs.openSync(filePath, flags);
  try {
    const stat = fs.fstatSync(fd, { bigint: true });
    if (!stat.isFile() || stat.nlink !== 1n || stat.size > BigInt(maxBytes)) {
      throw new Error(`Invalid protected JSON file: ${filePath}`);
    }
    const raw = fs.readFileSync(fd, 'utf8');
    return JSON.parse(raw);
  } finally {
    fs.closeSync(fd);
  }
}

function normalizeManifestRelativeKey(key) {
  if (typeof key !== 'string' || !key.length || key.length > 512) {
    throw new Error('Invalid relative path key in installation manifest.');
  }
  if (key.startsWith('/') || key.includes('\\') || key.includes('\0') || /^[A-Za-z]:/.test(key)) {
    throw new Error(`Unsafe path key in installation manifest: ${key}`);
  }
  const segments = key.split('/');
  if (segments.some(seg => !seg || seg === '.' || seg === '..' || seg === 'node_modules' || seg === '__pycache__')) {
    throw new Error(`Disallowed path segment in installation manifest: ${key}`);
  }
  if (segments[segments.length - 1].toLowerCase().endsWith('.pyc')) {
    throw new Error(`Compiled bytecode entry disallowed in installation manifest: ${key}`);
  }
  return key;
}

function collectReleaseFilesSync(releaseDir) {
  const files = new Map();
  const walk = dir => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (entry.name === 'node_modules' || entry.name === '__pycache__') continue;
      if (entry.isSymbolicLink()) {
        throw new Error(`Refusing symbolic link inside protected release: ${entry.name}`);
      }
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(full);
      } else if (entry.isFile()) {
        if (entry.name.toLowerCase().endsWith('.pyc')) continue;
        const rel = path.relative(releaseDir, full).split(path.sep).join('/');
        files.set(rel, full);
      } else {
        throw new Error(`Refusing non-regular entry inside protected release: ${entry.name}`);
      }
    }
  };
  walk(releaseDir);
  return files;
}

export function verifyInstalledReleaseSync(
  releaseDir,
  { stateDir = null, requireManifest = true, requireRpmMatch = true, requirePrivateFile = true } = {},
) {
  if (typeof releaseDir !== 'string' || !releaseDir.trim()) {
    throw new Error('A protected release directory path is required.');
  }
  const resolvedRelease = requirePrivateFile
    ? assertPrivateState(releaseDir)
    : (() => {
        const resolved = path.resolve(releaseDir);
        const st = fs.lstatSync(resolved);
        if (st.isSymbolicLink() || !st.isDirectory()) {
          throw new Error('Release directory must be an ordinary non-linked directory.');
        }
        return resolved;
      })();

  const perReleaseManifestPath = `${resolvedRelease}.installation.json`;
  const stateManifestPath = stateDir ? path.join(path.resolve(stateDir), 'installation.json') : null;

  let manifestPath = null;
  let manifest = null;
  if (fs.existsSync(perReleaseManifestPath)) {
    manifestPath = perReleaseManifestPath;
    manifest = readBoundedRegularJsonSync(manifestPath, { requirePrivate: requirePrivateFile });
  } else if (stateManifestPath && fs.existsSync(stateManifestPath)) {
    const candidate = readBoundedRegularJsonSync(stateManifestPath, { requirePrivate: requirePrivateFile });
    if (typeof candidate?.runtime === 'string' && path.resolve(candidate.runtime) === resolvedRelease) {
      manifestPath = stateManifestPath;
      manifest = candidate;
    }
  }

  if (!manifest) {
    if (!requireManifest) return null;
    throw new Error(`Missing installation integrity manifest for protected release ${path.basename(resolvedRelease)}.`);
  }

  if (typeof manifest.runtime !== 'string' || path.resolve(manifest.runtime) !== resolvedRelease) {
    throw new Error('Installation manifest runtime path mismatch.');
  }
  if (!manifest.sha256 || typeof manifest.sha256 !== 'object' || Array.isArray(manifest.sha256)) {
    throw new Error('Installation manifest missing sha256 file inventory.');
  }

  const expectedHashes = new Map();
  for (const [rawKey, rawHash] of Object.entries(manifest.sha256)) {
    const rel = normalizeManifestRelativeKey(rawKey);
    if (typeof rawHash !== 'string' || !HEX_SHA256_RE.test(rawHash)) {
      throw new Error(`Invalid SHA-256 digest recorded for ${rel}.`);
    }
    expectedHashes.set(rel, rawHash);
  }
  if (expectedHashes.size === 0) {
    throw new Error('Installation manifest file inventory cannot be empty.');
  }

  const actualFiles = collectReleaseFilesSync(resolvedRelease);
  if (actualFiles.size !== expectedHashes.size) {
    const missing = [...expectedHashes.keys()].filter(k => !actualFiles.has(k));
    const extra = [...actualFiles.keys()].filter(k => !expectedHashes.has(k));
    throw new Error(
      `Installed release file set mismatch (missing=${missing.slice(0, 3).join(',') || 'none'}, extra=${extra.slice(0, 3).join(',') || 'none'}).`,
    );
  }

  for (const [rel, expectedHash] of expectedHashes.entries()) {
    const full = actualFiles.get(rel);
    if (!full) {
      throw new Error(`Missing installed release file: ${rel}`);
    }
    const actualHash = sha256FileSync(full);
    if (actualHash !== expectedHash) {
      throw new Error(`Installed release file integrity check failed for ${rel}.`);
    }
  }

  if (requireRpmMatch && manifest.rpmManifestHash !== undefined && manifest.rpmManifestHash !== null) {
    const rpmFile = path.join(resolvedRelease, 'rpm.json');
    if (!fs.existsSync(rpmFile)) {
      throw new Error('Installed release is missing rpm.json required by installation manifest.');
    }
    const rpmDoc = readBoundedRegularJsonSync(rpmFile, { requirePrivate: false, maxBytes: 2 * 1024 * 1024 });
    if (rpmDoc?.manifestHash !== manifest.rpmManifestHash) {
      throw new Error('Installed release rpm.json manifestHash does not match installation.json.');
    }
  }

  return Object.freeze({
    manifestPath,
    runtime: resolvedRelease,
    fileCount: expectedHashes.size,
    rpmManifestHash: manifest.rpmManifestHash ?? null,
  });
}
