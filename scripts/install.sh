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
WORKSPACE=""
EXTRA_WORKSPACES=()
STATE_DIR="${HOME}/.agentdock-bridge"
BUNDLE=""
BUNDLE_URL=""
PUBKEY=""
ALLOW_UNSIGNED_LOCAL=0
ORIGIN=""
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
    --mode=*) MODE="${arg#*=}"; shift ;;
    --mode) need_arg "$1" "${2-}"; MODE="$2"; shift 2 ;;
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
    --origin=*) ORIGIN="${arg#*=}"; shift ;;
    --origin) need_arg "$1" "${2-}"; ORIGIN="$2"; shift 2 ;;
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

case "$MODE" in
  docker|native) ;;
  *) die "Invalid --mode \"$MODE\". Expected: docker or native." ;;
esac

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
  tar -tvzf "$archive" | node -e "
    const lines = require('node:fs').readFileSync(0, 'utf8').split(/\r?\n/).filter(Boolean);
    if (!lines.length) { console.error('Empty tar archive.'); process.exit(1); }
    for (const line of lines) {
      const ch = line[0];
      if (ch !== '-' && ch !== 'd') {
        console.error('Refusing non-regular tar entry (symlink/hardlink/special):', line);
        process.exit(1);
      }
    }
  " || die "Unsafe entry type rejected inside archive: $archive"

  tar -tzf "$archive" | node -e "
    const lines = require('node:fs').readFileSync(0, 'utf8').split(/\r?\n/).filter(Boolean);
    for (const p of lines) {
      if (p.startsWith('/') || p.includes('\\\\') || p.includes('\0') || /^[A-Za-z]:/.test(p) || p.split('/').includes('..')) {
        console.error('Unsafe archive traversal path:', p);
        process.exit(1);
      }
    }
  " || die "Unsafe path traversal rejected inside archive: $archive"

  tar -xzf "$archive" -C "$dest" --no-same-owner || die "Failed to extract release archive."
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

VERIFIER="${SCRIPT_DIR}/build-release-bundle.mjs"
if [[ "$SOURCE_KIND" != "checkout" && -f "${STAGE_BUNDLE}/scripts/build-release-bundle.mjs" && ! -f "$VERIFIER" ]]; then
  VERIFIER="${STAGE_BUNDLE}/scripts/build-release-bundle.mjs"
fi
if [[ ! -f "$VERIFIER" ]]; then
  die "Release bundle verifier scripts/build-release-bundle.mjs is missing."
fi

VERIFY_ARGS=(verify --bundle "$STAGE_BUNDLE" --profile "$PROFILE")
if [[ -n "$PUBKEY" ]]; then
  VERIFY_ARGS+=(--pubkey "$PUBKEY")
elif [[ "$ALLOW_UNSIGNED_LOCAL" -eq 1 && "$SOURCE_KIND" != "url" ]]; then
  VERIFY_ARGS+=(--allow-unsigned)
fi

VERIFY_JSON="$(node "$VERIFIER" "${VERIFY_ARGS[@]}")"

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
