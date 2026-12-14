#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# This file is part of LoomWard (织盾) and is licensed under GNU AGPLv3 with Additional Terms (see LICENSE and LICENSE-ADDITIONAL_TERMS-zh-CN.md; ref: LICENSE-ADDITIONAL_TERMS-en.md).
# One-click PQ-verified POSIX installer for composable LoomWard profiles.
set -euo pipefail

unset NODE_OPTIONS NODE_PATH NODE_TLS_REJECT_UNAUTHORIZED NODE_EXTRA_CA_CERTS NODE_USE_ENV_PROXY ELECTRON_RUN_AS_NODE LD_PRELOAD LD_LIBRARY_PATH DYLD_INSERT_LIBRARIES DYLD_LIBRARY_PATH DYLD_FRAMEWORK_PATH || true
umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
CHECKOUT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd -P)"

PROFILE="desktop"
MODE="docker"
MODE_EXPLICIT=0
WORKSPACE=""
EXTRA_WORKSPACES=()
STATE_DIR="${HOME}/.agentdock-bridge"
BUNDLE=""
BUNDLE_URL=""
PUBKEY=""
ALLOW_UNSIGNED_LOCAL=0
ORIGIN=""
ORIGIN_EXPLICIT=0
SECRET_BACKEND="auto"
IMAGE=""
CONTEXT=""
PROXY=""
ALLOW_OUTBOUND=""
DRY_RUN=0

STAGE_TEMP_DIR=""

cleanup() {
  if [[ -n "$STAGE_TEMP_DIR" && -d "$STAGE_TEMP_DIR" ]]; then
    rm -rf -- "$STAGE_TEMP_DIR" || true
  fi
}
trap cleanup EXIT INT TERM

die() {
  echo "Error: $*" >&2
  exit 1
}

print_help() {
  cat <<'EOF'
LoomWard one-click POSIX installer (Agent Runtime Guardrails)

Usage:
  scripts/install.sh [options]

Options:
  --profile <local-core|desktop|remote|full>  Deployment profile (default: desktop)
  --mode <docker|native>                      Sandbox mode (default: docker)
  --workspace <dir>                           Primary authorized workspace directory
  --extra-workspace <dir>                     Additional workspace root (repeatable; native mode)
  --state-dir <dir>                           Protected state directory (default: ~/.agentdock-bridge)
  --bundle <dir-or-tar.gz>                    Local release bundle directory or .tar.gz archive
  --bundle-url <https://...>                  HTTPS release bundle archive URL (requires --pubkey)
  --pubkey <pem>                              PQ public key PEM (ML-DSA / SLH-DSA)
  --allow-unsigned-local                      Allow unsigned local checkout or local bundle explicitly
  --origin <url>                              Origin URL (required https://... for remote profile)
  --secret-backend <auto|keychain|secret-service|posix-file>
  --image <name>                              Docker sandbox image (docker mode)
  --context <name>                            Local Docker context (docker mode)
  --proxy <url>                               Outbound proxy URL for Node download setup
  --allow-outbound <true|false>               Docker outbound network toggle
  --dry-run                                   Verify and print JSON install plan without writing stateDir
  --help, -h                                  Show this help message
EOF
}

need_arg() {
  local opt="$1"
  local val="${2-}"
  if [[ -z "$val" || "$val" == --* ]]; then
    die "Missing value for $opt"
  fi
}

while [[ $# -gt 0 ]]; do
  arg="$1"
  case "$arg" in
    --help|-h)
      print_help
      exit 0
      ;;
    --profile=*) PROFILE="${arg#*=}"; shift ;;
    --profile) need_arg "$1" "${2-}"; PROFILE="$2"; shift 2 ;;
    --mode=*) MODE="${arg#*=}"; MODE_EXPLICIT=1; shift ;;
    --mode) need_arg "$1" "${2-}"; MODE="$2"; MODE_EXPLICIT=1; shift 2 ;;
    --workspace=*) WORKSPACE="${arg#*=}"; shift ;;
    --workspace) need_arg "$1" "${2-}"; WORKSPACE="$2"; shift 2 ;;
    --extra-workspace=*) EXTRA_WORKSPACES+=("${arg#*=}"); shift ;;
    --extra-workspace) need_arg "$1" "${2-}"; EXTRA_WORKSPACES+=("$2"); shift 2 ;;
    --state-dir=*) STATE_DIR="${arg#*=}"; shift ;;
    --state-dir) need_arg "$1" "${2-}"; STATE_DIR="$2"; shift 2 ;;
    --bundle=*) BUNDLE="${arg#*=}"; shift ;;
    --bundle) need_arg "$1" "${2-}"; BUNDLE="$2"; shift 2 ;;
    --bundle-url=*) BUNDLE_URL="${arg#*=}"; shift ;;
    --bundle-url) need_arg "$1" "${2-}"; BUNDLE_URL="$2"; shift 2 ;;
    --pubkey=*) PUBKEY="${arg#*=}"; shift ;;
    --pubkey) need_arg "$1" "${2-}"; PUBKEY="$2"; shift 2 ;;
    --allow-unsigned-local) ALLOW_UNSIGNED_LOCAL=1; shift ;;
    --origin=*) ORIGIN="${arg#*=}"; ORIGIN_EXPLICIT=1; shift ;;
    --origin) need_arg "$1" "${2-}"; ORIGIN="$2"; ORIGIN_EXPLICIT=1; shift 2 ;;
    --secret-backend=*) SECRET_BACKEND="${arg#*=}"; shift ;;
    --secret-backend) need_arg "$1" "${2-}"; SECRET_BACKEND="$2"; shift 2 ;;
    --image=*) IMAGE="${arg#*=}"; shift ;;
    --image) need_arg "$1" "${2-}"; IMAGE="$2"; shift 2 ;;
    --context=*) CONTEXT="${arg#*=}"; shift ;;
    --context) need_arg "$1" "${2-}"; CONTEXT="$2"; shift 2 ;;
    --proxy=*) PROXY="${arg#*=}"; shift ;;
    --proxy) need_arg "$1" "${2-}"; PROXY="$2"; shift 2 ;;
    --allow-outbound=*) ALLOW_OUTBOUND="${arg#*=}"; shift ;;
    --allow-outbound) need_arg "$1" "${2-}"; ALLOW_OUTBOUND="$2"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    *)
      die "Unknown option: $arg"
      ;;
  esac
done

case "$PROFILE" in
  local-core|desktop|remote|full) ;;
  *) die "Invalid --profile \"$PROFILE\". Expected: local-core, desktop, remote, full." ;;
esac

if [[ "$PROFILE" == "local-core" ]]; then
  if [[ "$MODE_EXPLICIT" -eq 0 ]]; then
    MODE="native"
  elif [[ "$MODE" == "docker" ]]; then
    die "Profile 'local-core' excludes the 'sandbox' component and does not support --mode docker."
  fi
fi

case "$MODE" in
  docker|native) ;;
  *) die "Invalid --mode \"$MODE\". Expected: docker or native." ;;
esac

if [[ -n "$ALLOW_OUTBOUND" && "$ALLOW_OUTBOUND" != "true" && "$ALLOW_OUTBOUND" != "false" ]]; then
  die "Invalid --allow-outbound \"$ALLOW_OUTBOUND\". Expected: true or false."
fi

case "$SECRET_BACKEND" in
  auto|keychain|secret-service|posix-file) ;;
  *) die "Invalid --secret-backend \"$SECRET_BACKEND\"." ;;
esac

if [[ -n "$BUNDLE" && -n "$BUNDLE_URL" ]]; then
  die "Pass either --bundle or --bundle-url, not both."
fi

command -v node >/dev/null 2>&1 || die "Node.js 24+ (pinned v24.22.1) is required on PATH before running install.sh."
node -e "const major=Number(process.versions.node.split('.')[0]); if (!Number.isFinite(major) || major < 24) process.exit(1);" \
  || die "Node.js 24+ (pinned v24.22.1) is required; found $(node -v 2>/dev/null || echo unknown)."

if [[ "$PROFILE" == "remote" ]]; then
  if [[ -n "$ORIGIN" && ! "$ORIGIN" =~ ^https://[^[:space:]]+$ ]]; then
    die "Remote profile requires an explicit https:// origin URL."
  fi
  if [[ "$DRY_RUN" -eq 0 && -z "$ORIGIN" ]]; then
    die "Remote profile requires --origin https://<your-worker-domain>."
  fi
  if [[ -z "$ORIGIN" ]]; then
    ORIGIN="https://bridge.example.test"
  fi
elif [[ -z "$ORIGIN" ]]; then
  ORIGIN="http://127.0.0.1"
fi

if [[ -n "$PUBKEY" ]]; then
  [[ ! -L "$PUBKEY" && -f "$PUBKEY" ]] || die "--pubkey must be an existing regular non-symlink file: $PUBKEY"
fi

if [[ -n "$BUNDLE_URL" ]]; then
  if [[ ! "$BUNDLE_URL" =~ ^https://[^[:space:]]+$ ]]; then
    die "--bundle-url must use https:// with no whitespace or control characters."
  fi
  if [[ "$ALLOW_UNSIGNED_LOCAL" -eq 1 ]]; then
    die "--allow-unsigned-local cannot be used with remote --bundle-url downloads."
  fi
  if [[ -z "$PUBKEY" ]]; then
    die "--bundle-url requires --pubkey <pem> for PQ signature verification."
  fi
fi

validate_and_extract_tar() {
  local archive="$1"
  local dest="$2"
  command -v tar >/dev/null 2>&1 || die "tar is required to inspect and extract bundle archives."
  node -e "
    const fs = require('node:fs');
    const st = fs.lstatSync(process.argv[1], { throwIfNoEntry: false });
    if (!st || st.isSymbolicLink() || !st.isFile()) { console.error('Archive must be a regular non-symlink file.'); process.exit(1); }
    if (st.size > 256 * 1024 * 1024) { console.error('Archive exceeded 256 MiB limit.'); process.exit(1); }
  " "$archive" || die "Invalid or oversized archive: $archive"

  LC_ALL=C tar -tvzf "$archive" | node -e "
    const lines = require('node:fs').readFileSync(0, 'utf8').split(/\r?\n/).filter(Boolean);
    if (!lines.length) { console.error('Empty tar archive.'); process.exit(1); }
    if (lines.length > 20000) { console.error('Tar archive exceeds 20000 entry limit.'); process.exit(1); }
    const maxTotalBytes = 512 * 1024 * 1024;
    let totalBytes = 0;
    for (const line of lines) {
      const ch = line[0];
      if (ch !== '-' && ch !== 'd') {
        console.error('Refusing non-regular tar entry (symlink/hardlink/special):', line);
        process.exit(1);
      }
      if (ch === '-') {
        const match = line.match(/\s(\d+)\s+(?:\d{4}-\d{2}-\d{2}|(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d)/);
        if (!match) {
          console.error('Unparseable tar entry size:', line);
          process.exit(1);
        }
        const entrySize = Number(match[1]);
        if (!Number.isSafeInteger(entrySize) || entrySize < 0) {
          console.error('Invalid tar entry size:', line);
          process.exit(1);
        }
        totalBytes += entrySize;
        if (totalBytes > maxTotalBytes) {
          console.error('Tar archive uncompressed size exceeds 512 MiB limit.');
          process.exit(1);
        }
      }
    }
  " || die "Unsafe or oversized entry rejected inside archive: $archive"

  tar -tzf "$archive" | node -e "
    const lines = require('node:fs').readFileSync(0, 'utf8').split(/\r?\n/).filter(Boolean);
    if (lines.length > 20000) { console.error('Tar archive exceeds 20000 entry limit.'); process.exit(1); }
    for (const p of lines) {
      if (p.startsWith('/') || p.includes('\\\\') || p.includes('\0') || /^[A-Za-z]:/.test(p) || p.split('/').includes('..')) {
        console.error('Unsafe archive traversal path:', p);
        process.exit(1);
      }
    }
  " || die "Unsafe path traversal rejected inside archive: $archive"

  tar -xzf "$archive" -C "$dest" --no-same-owner || die "Failed to extract release archive."

  node -e "
    const fs = require('node:fs');
    const path = require('node:path');
    const root = path.resolve(process.argv[1]);
    let count = 0;
    let totalBytes = 0;
    const maxEntries = 20000;
    const maxBytes = 512 * 1024 * 1024;
    function walk(dir) {
      const entries = fs.readdirSync(dir, { withFileTypes: true });
      for (const entry of entries) {
        count += 1;
        if (count > maxEntries) throw new Error('Extracted bundle exceeds 20000 entry limit.');
        const full = path.join(dir, entry.name);
        const st = fs.lstatSync(full);
        if (st.isSymbolicLink()) throw new Error('Extracted bundle contains symbolic link: ' + entry.name);
        if (st.isDirectory()) {
          walk(full);
        } else if (st.isFile()) {
          totalBytes += st.size;
          if (totalBytes > maxBytes) throw new Error('Extracted bundle exceeds 512 MiB size limit.');
        } else {
          throw new Error('Extracted bundle contains non-regular entry: ' + entry.name);
        }
      }
    }
    walk(root);
  " "$dest" || die "Unsafe or oversized extracted archive rejected: $archive"
}

download_bundle_tls_pq() {
  local url="$1"
  local dest="$2"
  node -e "
    const fs = require('node:fs');
    const https = require('node:https');
    const url = process.argv[1];
    const dest = process.argv[2];
    const maxBytes = 256 * 1024 * 1024;
    const req = https.get(url, {
      minVersion: 'TLSv1.3',
      maxVersion: 'TLSv1.3',
      ecdhCurve: 'X25519MLKEM768',
      rejectUnauthorized: true,
      timeout: 300000,
    }, res => {
      if (res.statusCode !== 200) {
        res.resume();
        console.error('Download failed with HTTP ' + res.statusCode + ' (redirects are disabled).');
        process.exit(1);
      }
      const fd = fs.openSync(dest, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | (fs.constants.O_NOFOLLOW || 0), 0o600);
      let bytes = 0;
      res.on('data', chunk => {
        bytes += chunk.length;
        if (bytes > maxBytes) {
          res.destroy();
          try { fs.closeSync(fd); } catch {}
          fs.rmSync(dest, { force: true });
          console.error('Archive exceeded 256 MiB download limit.');
          process.exit(1);
        }
        fs.writeSync(fd, chunk);
      });
      res.on('end', () => {
        try { fs.fsyncSync(fd); fs.closeSync(fd); } catch {}
        if (!res.complete) {
          fs.rmSync(dest, { force: true });
          console.error('Download ended prematurely.');
          process.exit(1);
        }
      });
      res.on('error', err => {
        try { fs.closeSync(fd); } catch {}
        fs.rmSync(dest, { force: true });
        console.error(err.message);
        process.exit(1);
      });
    });
    req.on('timeout', () => {
      req.destroy(new Error('Bundle download timed out.'));
    });
    req.on('error', err => {
      fs.rmSync(dest, { force: true });
      console.error(err.message);
      process.exit(1);
    });
  " "$url" "$dest" || die "Failed to download bundle over TLS 1.3 (X25519MLKEM768)."
}

STAGE_BUNDLE=""
SOURCE_KIND=""

if [[ -n "$BUNDLE_URL" ]]; then
  SOURCE_KIND="url"
  if [[ "$DRY_RUN" -eq 1 ]]; then
    node -e "
      console.log(JSON.stringify({
        dryRun: true,
        profile: process.argv[1],
        mode: process.argv[2],
        stateDir: process.argv[3],
        workspace: process.argv[4] || null,
        origin: process.argv[5],
        sourceKind: 'url',
        bundleUrl: process.argv[6],
        pubkey: process.argv[7],
        signatureVerified: false,
        signatureRequired: true,
        downloaded: false,
      }, null, 2));
    " "$PROFILE" "$MODE" "$STATE_DIR" "$WORKSPACE" "$ORIGIN" "$BUNDLE_URL" "$PUBKEY"
    exit 0
  fi
  STAGE_TEMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/loomward-install.XXXXXX")"
  chmod 700 "$STAGE_TEMP_DIR"
  DL_FILE="${STAGE_TEMP_DIR}/bundle.tar.gz"
  EXTRACT_DIR="${STAGE_TEMP_DIR}/extracted"
  mkdir -p -m 700 "$EXTRACT_DIR"
  download_bundle_tls_pq "$BUNDLE_URL" "$DL_FILE"
  validate_and_extract_tar "$DL_FILE" "$EXTRACT_DIR"
  STAGE_BUNDLE="$EXTRACT_DIR"
elif [[ -n "$BUNDLE" ]]; then
  [[ ! -L "$BUNDLE" ]] || die "--bundle path must not be a symbolic link: $BUNDLE"
  if [[ -d "$BUNDLE" ]]; then
    SOURCE_KIND="directory"
    STAGE_BUNDLE="$(cd "$BUNDLE" && pwd -P)"
  elif [[ -f "$BUNDLE" ]]; then
    SOURCE_KIND="archive"
    STAGE_TEMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/loomward-install.XXXXXX")"
    chmod 700 "$STAGE_TEMP_DIR"
    EXTRACT_DIR="${STAGE_TEMP_DIR}/extracted"
    mkdir -p -m 700 "$EXTRACT_DIR"
    validate_and_extract_tar "$BUNDLE" "$EXTRACT_DIR"
    STAGE_BUNDLE="$EXTRACT_DIR"
  else
    die "--bundle must be a directory or .tar.gz archive: $BUNDLE"
  fi
else
  SOURCE_KIND="checkout"
  if [[ ! -f "${CHECKOUT_ROOT}/components.manifest.json" || ! -f "${CHECKOUT_ROOT}/scripts/build-release-bundle.mjs" ]]; then
    die "No local LoomWard checkout detected. Supply --bundle <path> --pubkey <pem> or --bundle-url <https://...> --pubkey <pem>."
  fi
  if [[ "$ALLOW_UNSIGNED_LOCAL" -ne 1 ]]; then
    die "Installing directly from an unsigned checkout requires --allow-unsigned-local (or pass a PQ-signed --bundle with --pubkey)."
  fi
  STAGE_TEMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/loomward-stage.XXXXXX")"
  chmod 700 "$STAGE_TEMP_DIR"
  STAGE_BUNDLE="${STAGE_TEMP_DIR}/bundle"
  BUILD_ARGS=(build --source "$CHECKOUT_ROOT" --profile "$PROFILE" --out "$STAGE_BUNDLE")
  if [[ -d "${CHECKOUT_ROOT}/node_modules" ]]; then
    BUILD_ARGS+=(--include-deps)
  fi
  node "${CHECKOUT_ROOT}/scripts/build-release-bundle.mjs" "${BUILD_ARGS[@]}" >/dev/null \
    || die "Failed to assemble profile release bundle from checkout."
fi

verify_bundle_standalone() {
  local bundle_dir="$1"
  local expected_profile="$2"
  local pubkey_file="$3"
  local allow_unsigned="$4"
  node --input-type=module -e '
    import fs from "node:fs";
    import path from "node:path";
    import crypto from "node:crypto";

    const [bundleDir, expectedProfile, pubkeyPath, allowUnsignedArg] = process.argv.slice(1);
    const allowUnsigned = allowUnsignedArg === "1";
    const BUNDLE_SCHEMA_VERSION = 1;
    const BUNDLE_FORMAT = "loomward-release-bundle/v1";
    const HEX_SHA256_RE = /^[a-f0-9]{64}$/;
    const ALLOWED_PQ_SIGN_ALGORITHMS = ["ml-dsa-65", "ml-dsa-87", "slh-dsa-sha2-128f", "slh-dsa-shake-128f"];
    const PQ_ALG_SET = new Set(ALLOWED_PQ_SIGN_ALGORITHMS);
    const MAX_JSON_BYTES = 16 * 1024 * 1024;
    const MAX_CANONICAL_DEPTH = 64;

    function canonical(value, depth = 0) {
      if (depth > MAX_CANONICAL_DEPTH) throw new RangeError("Canonical JSON nesting depth exceeded.");
      if (value && typeof value === "object" && typeof value.toJSON === "function") value = value.toJSON();
      if (Array.isArray(value)) {
        return "[" + Array.from(value, item => (item === undefined || typeof item === "function" || typeof item === "symbol" ? "null" : canonical(item, depth + 1))).join(",") + "]";
      }
      if (value && typeof value === "object") {
        const keys = Object.keys(value)
          .filter(key => value[key] !== undefined && typeof value[key] !== "function" && typeof value[key] !== "symbol")
          .sort();
        return "{" + keys.map(key => JSON.stringify(key) + ":" + canonical(value[key], depth + 1)).join(",") + "}";
      }
      return JSON.stringify(value);
    }

    function readRegularFileSync(filePath, { encoding = null, maxBytes = MAX_JSON_BYTES } = {}) {
      const st = fs.lstatSync(filePath, { throwIfNoEntry: false });
      if (!st || st.isSymbolicLink() || !st.isFile()) {
        throw new Error("Expected ordinary non-symlink file: " + filePath);
      }
      if (st.size > maxBytes) {
        throw new Error("File exceeds maximum allowed size: " + filePath);
      }
      const fd = fs.openSync(filePath, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
      try {
        const fst = fs.fstatSync(fd);
        if (!fst.isFile() || fst.size > maxBytes) throw new Error("Invalid file handle: " + filePath);
        const buf = fs.readFileSync(fd);
        return encoding ? buf.toString(encoding) : buf;
      } finally {
        fs.closeSync(fd);
      }
    }

    function readRegularJsonSync(filePath) {
      return JSON.parse(readRegularFileSync(filePath, { encoding: "utf8" }));
    }

    function sha256FileSync(filePath) {
      const fd = fs.openSync(filePath, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
      try {
        const st = fs.fstatSync(fd);
        if (!st.isFile()) throw new Error("Expected regular file for integrity hashing: " + filePath);
        const h = crypto.createHash("sha256");
        const buf = Buffer.allocUnsafe(65536);
        while (true) {
          const n = fs.readSync(fd, buf, 0, buf.length, null);
          if (!n) break;
          h.update(buf.subarray(0, n));
        }
        return h.digest("hex");
      } finally {
        fs.closeSync(fd);
      }
    }

    function assertNonSymlinkDir(dirPath, label) {
      const resolved = path.resolve(dirPath);
      const st = fs.lstatSync(resolved, { throwIfNoEntry: false });
      if (!st || st.isSymbolicLink() || !st.isDirectory()) {
        throw new Error(label + " must be an ordinary non-linked directory: " + resolved);
      }
      return resolved;
    }

    function assertSafeRelKey(rel) {
      if (typeof rel !== "string" || !rel || rel.startsWith("/") || rel.includes("\\") || rel.includes("\0")) {
        throw new Error("Unsafe release bundle path key: " + String(rel));
      }
      const segs = rel.split("/");
      if (segs.some(s => !s || s === "." || s === "..")) {
        throw new Error("Unsafe release bundle relative path: " + rel);
      }
      return rel;
    }

    function collectDeterministicFilesSync(baseDir, { skipRootFiles = new Set(), skipRootDirs = new Set(), includeNodeModulesOnly = false } = {}) {
      const files = new Map();
      const rootPrefix = includeNodeModulesOnly ? path.join(baseDir, "node_modules") : baseDir;
      if (includeNodeModulesOnly && !fs.existsSync(rootPrefix)) {
        throw new Error("Bundle declares includesNodeModules=true but node_modules directory is missing.");
      }
      function walk(currentDir, currentRelPrefix) {
        const st = fs.lstatSync(currentDir);
        if (st.isSymbolicLink() || !st.isDirectory()) {
          throw new Error("Refusing symbolic link or non-directory inside release bundle: " + (currentRelPrefix || "."));
        }
        const entries = fs.readdirSync(currentDir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
        for (const entry of entries) {
          if (entry.isSymbolicLink()) {
            throw new Error("Refusing symbolic link inside release bundle: " + (currentRelPrefix ? currentRelPrefix + "/" + entry.name : entry.name));
          }
          const rel = currentRelPrefix ? currentRelPrefix + "/" + entry.name : entry.name;
          const full = path.join(currentDir, entry.name);
          if (entry.isDirectory()) {
            if (!includeNodeModulesOnly && currentDir === baseDir && skipRootDirs.has(entry.name)) continue;
            if (entry.name === "__pycache__") continue;
            walk(full, rel);
          } else if (entry.isFile()) {
            if (!includeNodeModulesOnly && currentDir === baseDir && skipRootFiles.has(entry.name)) continue;
            if (entry.name.toLowerCase().endsWith(".pyc")) continue;
            files.set(rel, sha256FileSync(full));
          } else {
            throw new Error("Refusing non-regular entry inside release bundle: " + rel);
          }
        }
      }
      walk(rootPrefix, "");
      return Object.fromEntries([...files.entries()].sort(([a], [b]) => a.localeCompare(b)));
    }

    function computeNodeModulesDigest(root) {
      const map = collectDeterministicFilesSync(root, { includeNodeModulesOnly: true });
      const h = crypto.createHash("sha256");
      for (const [rel, sha] of Object.entries(map)) {
        h.update(rel + ":" + sha + "\n");
      }
      return "sha256:" + h.digest("hex");
    }

    function verifyCanonicalPq(payload, sigDoc, publicKeyPem) {
      if (!sigDoc || typeof sigDoc !== "object" || Array.isArray(sigDoc)) {
        throw new TypeError("Signature envelope must be an object with algorithm and base64 signature.");
      }
      const alg = sigDoc.algorithm;
      if (typeof alg !== "string" || !PQ_ALG_SET.has(alg)) {
        throw new TypeError("Unsupported PQ signing algorithm: " + String(alg));
      }
      if (typeof sigDoc.signature !== "string" || !sigDoc.signature.length) return false;
      const keyObj = crypto.createPublicKey(publicKeyPem);
      if (!keyObj || (keyObj.type !== "public" && keyObj.type !== "private")) {
        throw new TypeError("Expected a valid public KeyObject or PEM for PQ verification.");
      }
      if (!PQ_ALG_SET.has(keyObj.asymmetricKeyType) || keyObj.asymmetricKeyType !== alg) {
        throw new TypeError("Public key algorithm does not match envelope algorithm.");
      }
      const encoded = Buffer.from(canonical(payload), "utf8");
      const sigBytes = Buffer.from(sigDoc.signature, "base64");
      if (!sigBytes.length) return false;
      return crypto.verify(null, encoded, keyObj, sigBytes);
    }

    function resolveClosureIds(compManifest, { profileName, ids }) {
      if (!compManifest || !Array.isArray(compManifest.components) || !compManifest.profiles || typeof compManifest.profiles !== "object") {
        throw new Error("Invalid components.manifest.json in release bundle.");
      }
      const byId = Object.fromEntries(compManifest.components.map(c => [c.id, c]));
      const selected = new Set();
      for (const comp of compManifest.components) {
        if (comp.mandatory) selected.add(comp.id);
      }
      let mandatoryInspectors = [];
      if (profileName) {
        const entry = compManifest.profiles[profileName];
        if (!entry || !Array.isArray(entry.components)) {
          throw new Error("Unknown profile in components.manifest.json: " + String(profileName));
        }
        for (const cid of entry.components) selected.add(cid);
        mandatoryInspectors = Array.isArray(entry.mandatoryInspectors) ? [...entry.mandatoryInspectors] : [];
      }
      if (Array.isArray(ids)) {
        for (const cid of ids) {
          if (!Object.hasOwn(byId, cid)) throw new Error("Unknown component id: " + String(cid));
          selected.add(cid);
        }
      }
      const resolved = new Set();
      const visiting = new Set();
      function addDeps(id) {
        if (resolved.has(id)) return;
        if (visiting.has(id)) throw new Error("Dependency cycle detected in components.manifest.json: " + id);
        const comp = byId[id];
        if (!comp) throw new Error("Unknown component id: " + id);
        visiting.add(id);
        for (const dep of (comp.dependsOn || [])) addDeps(dep);
        visiting.delete(id);
        resolved.add(id);
      }
      for (const id of selected) addDeps(id);
      for (const insp of mandatoryInspectors) addDeps(insp);
      return [...resolved].sort();
    }

    const resolvedBundle = assertNonSymlinkDir(bundleDir, "bundleDir");
    const manifest = readRegularJsonSync(path.join(resolvedBundle, "bundle.manifest.json"));
    if (manifest?.schemaVersion !== BUNDLE_SCHEMA_VERSION || manifest?.format !== BUNDLE_FORMAT) {
      throw new Error("Unsupported release bundle format: " + String(manifest?.format || "unknown"));
    }

    if (!pubkeyPath && !allowUnsigned) {
      throw new Error("Release bundle PQ signature verification requires --pubkey (or explicit --allow-unsigned for local dev bundles).");
    }
    let sigDoc = null;
    if (pubkeyPath) {
      const pubkeyPem = readRegularFileSync(path.resolve(pubkeyPath), { encoding: "utf8", maxBytes: 1024 * 1024 });
      sigDoc = readRegularJsonSync(path.join(resolvedBundle, "bundle.manifest.sig.json"));
      if (sigDoc?.schemaVersion !== BUNDLE_SCHEMA_VERSION) {
        throw new Error("Invalid release bundle signature schemaVersion.");
      }
      const manifestSha256 = crypto.createHash("sha256").update(Buffer.from(canonical(manifest), "utf8")).digest("hex");
      if (sigDoc.manifestSha256 !== manifestSha256) {
        throw new Error("Release bundle signature manifestSha256 mismatch.");
      }
      if (!verifyCanonicalPq(manifest, sigDoc, pubkeyPem)) {
        throw new Error("Release bundle PQ signature verification failed.");
      }
    }

    if (!manifest.files || typeof manifest.files !== "object" || Array.isArray(manifest.files)) {
      throw new Error("Release bundle manifest is missing files inventory.");
    }
    if (expectedProfile && manifest.profile !== expectedProfile) {
      throw new Error("Release bundle profile mismatch.");
    }
    if (!Array.isArray(manifest.components) || !manifest.components.length) {
      throw new Error("Release bundle manifest missing components list.");
    }
    const compManifest = readRegularJsonSync(path.join(resolvedBundle, "components.manifest.json"));
    const expectedClosure = resolveClosureIds(compManifest, { profileName: manifest.profile || null, ids: manifest.components });
    const actualSorted = [...manifest.components].sort();
    if (actualSorted.length !== expectedClosure.length || !actualSorted.every((c, i) => c === expectedClosure[i])) {
      throw new Error("Release bundle component list does not match valid dependency closure.");
    }
    if (manifest.profile) {
      const baseIds = resolveClosureIds(compManifest, { profileName: manifest.profile, ids: null });
      const actualSet = new Set(manifest.components);
      for (const reqId of baseIds) {
        if (!actualSet.has(reqId)) throw new Error("Release bundle missing required profile component: " + reqId);
      }
    }

    const expectedHashes = new Map();
    for (const [rawKey, rawHash] of Object.entries(manifest.files)) {
      const rel = assertSafeRelKey(rawKey);
      if (typeof rawHash !== "string" || !HEX_SHA256_RE.test(rawHash)) {
        throw new Error("Invalid SHA-256 digest in bundle manifest for " + rel);
      }
      expectedHashes.set(rel, rawHash);
    }
    if (expectedHashes.size === 0 || manifest.fileCount !== expectedHashes.size) {
      throw new Error("Release bundle manifest fileCount does not match files map.");
    }

    const nmPath = path.join(resolvedBundle, "node_modules");
    const nmStat = fs.lstatSync(nmPath, { throwIfNoEntry: false });
    if (nmStat?.isSymbolicLink()) {
      throw new Error("Refusing symbolic link at node_modules in release bundle.");
    }
    const nmExists = Boolean(nmStat);
    if (manifest.includesNodeModules === true) {
      if (!nmExists) throw new Error("Release bundle declares includesNodeModules=true but node_modules is missing.");
      if (computeNodeModulesDigest(resolvedBundle) !== manifest.nodeModulesDigest) {
        throw new Error("Release bundle node_modules digest mismatch.");
      }
    } else if (nmExists) {
      throw new Error("Release bundle contains unexpected node_modules not covered by manifest.");
    }

    const actualFiles = collectDeterministicFilesSync(resolvedBundle, {
      skipRootDirs: new Set(["node_modules"]),
      skipRootFiles: new Set(["bundle.manifest.json", "bundle.manifest.sig.json"]),
    });
    const expectedKeys = [...expectedHashes.keys()].sort();
    const actualKeys = Object.keys(actualFiles).sort();
    if (expectedKeys.length !== actualKeys.length || !expectedKeys.every((k, i) => k === actualKeys[i])) {
      throw new Error("Release bundle file inventory mismatch.");
    }
    for (const rel of expectedKeys) {
      if (actualFiles[rel] !== expectedHashes.get(rel)) {
        throw new Error("Release bundle SHA-256 verification failed for " + rel);
      }
    }

    const rpmDoc = readRegularJsonSync(path.join(resolvedBundle, "rpm.json"));
    if (rpmDoc?.manifestHash !== manifest.rpmManifestHash) {
      throw new Error("Release bundle rpm.json manifestHash mismatch.");
    }

    console.log(JSON.stringify({
      bundleDir: resolvedBundle,
      profile: manifest.profile ?? null,
      version: manifest.version,
      components: manifest.components,
      rootPlugins: manifest.rootPlugins || [],
      extensions: manifest.extensions || [],
      mandatoryInspectors: manifest.mandatoryInspectors || [],
      rpmManifestHash: manifest.rpmManifestHash,
      fileCount: manifest.fileCount,
      includesNodeModules: Boolean(manifest.includesNodeModules),
      verifiedSignature: Boolean(pubkeyPath),
      algorithm: sigDoc?.algorithm ?? null,
    }));
  ' "$bundle_dir" "$expected_profile" "$pubkey_file" "$allow_unsigned"
}

VERIFIER="${SCRIPT_DIR}/build-release-bundle.mjs"
if [[ ! -L "$VERIFIER" && -f "$VERIFIER" ]]; then
  VERIFY_ARGS=(verify --bundle "$STAGE_BUNDLE" --profile "$PROFILE")
  if [[ -n "$PUBKEY" ]]; then
    VERIFY_ARGS+=(--pubkey "$PUBKEY")
  elif [[ "$ALLOW_UNSIGNED_LOCAL" -eq 1 && "$SOURCE_KIND" != "url" ]]; then
    VERIFY_ARGS+=(--allow-unsigned)
  fi
  VERIFY_JSON="$(node "$VERIFIER" "${VERIFY_ARGS[@]}")"
else
  STANDALONE_ALLOW_UNSIGNED=0
  if [[ -z "$PUBKEY" && "$ALLOW_UNSIGNED_LOCAL" -eq 1 && "$SOURCE_KIND" != "url" ]]; then
    STANDALONE_ALLOW_UNSIGNED=1
  fi
  VERIFY_JSON="$(verify_bundle_standalone "$STAGE_BUNDLE" "$PROFILE" "$PUBKEY" "$STANDALONE_ALLOW_UNSIGNED")"
fi

if [[ "$DRY_RUN" -eq 1 ]]; then
  node -e "
    const verify = JSON.parse(process.argv[1]);
    console.log(JSON.stringify({
      dryRun: true,
      profile: process.argv[2],
      mode: process.argv[3],
      stateDir: process.argv[4],
      workspace: process.argv[5] || null,
      origin: process.argv[6],
      sourceKind: process.argv[7],
      signatureVerified: Boolean(verify.verifiedSignature),
      allowUnsignedLocal: process.argv[8] === '1',
      algorithm: verify.algorithm,
      bundleFileCount: verify.fileCount,
      includesNodeModules: verify.includesNodeModules,
      rpmManifestHash: verify.rpmManifestHash,
      components: verify.components,
    }, null, 2));
  " "$VERIFY_JSON" "$PROFILE" "$MODE" "$STATE_DIR" "$WORKSPACE" "$ORIGIN" "$SOURCE_KIND" "$ALLOW_UNSIGNED_LOCAL"
  exit 0
fi

[[ -n "$WORKSPACE" ]] || die "--workspace <dir> is required for installation."
[[ ! -L "$WORKSPACE" && -d "$WORKSPACE" ]] || die "--workspace must be an existing non-symlink directory: $WORKSPACE"
if [[ ${#EXTRA_WORKSPACES[@]} -gt 0 ]]; then
  for extra_ws in "${EXTRA_WORKSPACES[@]}"; do
    [[ ! -L "$extra_ws" && -d "$extra_ws" ]] || die "--extra-workspace must be an existing non-symlink directory: $extra_ws"
  done
fi

HOST_CLI="${STAGE_BUNDLE}/scripts/host-cli.mjs"
[[ ! -L "$HOST_CLI" && -f "$HOST_CLI" ]] || die "Staged bundle is missing scripts/host-cli.mjs."

if [[ ! -f "${STATE_DIR}/config.json" ]]; then
  node "$HOST_CLI" setup \
    --state-dir "$STATE_DIR" \
    --roots "$WORKSPACE" \
    --origin "$ORIGIN" \
    --secret-backend "$SECRET_BACKEND" >/dev/null
fi

INSTALL_ARGS=(
  install
  --source-dir "$STAGE_BUNDLE"
  --state-dir "$STATE_DIR"
  --workspace "$WORKSPACE"
  --mode "$MODE"
  --profile "$PROFILE"
)
if [[ ${#EXTRA_WORKSPACES[@]} -gt 0 ]]; then
  for extra_ws in "${EXTRA_WORKSPACES[@]}"; do
    INSTALL_ARGS+=(--extra-workspace "$extra_ws")
  done
fi
if [[ "$ORIGIN_EXPLICIT" -eq 1 ]]; then INSTALL_ARGS+=(--origin "$ORIGIN"); fi
if [[ -n "$IMAGE" ]]; then INSTALL_ARGS+=(--image "$IMAGE"); fi
if [[ -n "$CONTEXT" ]]; then INSTALL_ARGS+=(--context "$CONTEXT"); fi
if [[ -n "$PROXY" ]]; then INSTALL_ARGS+=(--proxy "$PROXY"); fi
if [[ -n "$ALLOW_OUTBOUND" ]]; then INSTALL_ARGS+=(--allow-outbound "$ALLOW_OUTBOUND"); fi

INSTALL_OUT="$(node "$HOST_CLI" "${INSTALL_ARGS[@]}")"
echo "$INSTALL_OUT"
echo "LoomWard profile \"$PROFILE\" installed under $STATE_DIR"
echo "Launchers: ${STATE_DIR}/start, ${STATE_DIR}/stop, ${STATE_DIR}/status, ${STATE_DIR}/approve"
if node -e "const v=JSON.parse(process.argv[1]); process.exit(Array.isArray(v.components)&&v.components.includes('console')?0:1);" "$VERIFY_JSON"; then
  echo "WebUI launcher: ${STATE_DIR}/webui"
fi
