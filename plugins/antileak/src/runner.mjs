// SPDX-License-Identifier: AGPL-3.0-only
// This file is part of LoomWard (织盾) and is licensed under GNU AGPLv3 with Additional Terms (see LICENSE and LICENSE-ADDITIONAL_TERMS-zh-CN.md; ref: LICENSE-ADDITIONAL_TERMS-en.md).
// Out-of-process offline runner for plugins/antileak/engine/check.py (never passes --net, minimal sanitized env, fail-closed).
import fs from 'node:fs';
import path from 'node:path';
import { execFile, spawn } from 'node:child_process';
import { StringDecoder } from 'node:string_decoder';
import { validateContentInspectVerdict } from '@loomward/shared';

const ENGINE_DIR = path.resolve(import.meta.dirname, '..', 'engine');
const DEFAULT_CHECK_SCRIPT = path.join(ENGINE_DIR, 'check.py');
const DEFAULT_POLICY_FILE = path.join(ENGINE_DIR, 'policy.json');
const DEFAULT_REFRESH_SCRIPT = path.join(ENGINE_DIR, 'refresh-private.py');
const DEFAULT_RESOLVE_SCRIPT = path.join(ENGINE_DIR, 'resolve-private.py');
export const MAX_INPUT_BYTES = 1024 * 1024;
export const MAX_POLICY_BYTES = 128 * 1024;
const MAX_OUTPUT_BYTES = 16384;
export const DEFAULT_EXEMPT_TOOLS = Object.freeze(new Set(['computer_context', 'command_status', 'stop_command']));

function windowsTaskkillPath() {
  const systemRoot = process.env.SystemRoot || 'C:\\Windows';
  return path.join(systemRoot, 'System32', 'taskkill.exe');
}

function killProcessTree(proc) {
  const pid = proc?.pid;
  if (!Number.isInteger(pid) || pid <= 0) {
    try { proc?.kill('SIGKILL'); } catch {}
    return;
  }
  if (process.platform === 'win32') {
    try {
      execFile(windowsTaskkillPath(), ['/T', '/F', '/PID', String(pid)], { windowsHide: true, timeout: 3000 }, () => {});
    } catch {}
    try { proc.kill(); } catch {}
    return;
  }
  let groupKilled = false;
  try {
    process.kill(-pid, 'SIGKILL');
    groupKilled = true;
  } catch {}
  if (!groupKilled) {
    try { proc.kill('SIGKILL'); } catch {}
  }
}

function sanitizedChildEnv({ policyPath, cachePath }) {
  const env = {
    PYTHONUTF8: '1',
    PYTHONIOENCODING: 'utf-8',
    PYTHONDONTWRITEBYTECODE: '1',
    LOOMWARD_ANTILEAK_POLICY: policyPath,
    LOOMWARD_ANTILEAK_CACHE: cachePath,
    LOOMWARD_ANTILEAK_REFRESH: DEFAULT_REFRESH_SCRIPT,
    LOOMWARD_ANTILEAK_RESOLVE: DEFAULT_RESOLVE_SCRIPT,
  };
  for (const key of ['PATH', 'LANG', 'LC_ALL', 'LC_CTYPE', 'TMPDIR', 'TEMP', 'TMP', 'SystemRoot', 'WINDIR']) {
    if (typeof process.env[key] === 'string') env[key] = process.env[key];
  }
  return env;
}

export function classifyViolationFromStderr(rawStderr) {
  const text = String(rawStderr || '');
  if (/\[R7\]|^\s*SECRET:|凭据已脱敏/im.test(text)) {
    return {
      ruleId: 'ANTILEAK-R7',
      reason: 'Blocked by offline anti-leak guardrail (R7 credential or secret pattern).',
    };
  }
  if (/\[R1\]|私有仓名/i.test(text)) {
    return {
      ruleId: 'ANTILEAK-R1',
      reason: 'Blocked by offline anti-leak guardrail (R1 private repository reference).',
    };
  }
  if (/\[R4\]|业务标识/i.test(text)) {
    return {
      ruleId: 'ANTILEAK-R4',
      reason: 'Blocked by offline anti-leak guardrail (R4 internal business identifier).',
    };
  }
  if (/\[R2\]/i.test(text)) {
    return {
      ruleId: 'ANTILEAK-R2',
      reason: 'Blocked by offline anti-leak guardrail (R2 sensitive pattern or model reference).',
    };
  }
  return {
    ruleId: 'ANTILEAK-R1-R7',
    reason: 'Blocked by offline R1-R7 anti-leak guardrail.',
  };
}

function extractExemptTools(parsed) {
  if (parsed.exempt_tools === undefined) {
    return new Set(DEFAULT_EXEMPT_TOOLS);
  }
  if (!Array.isArray(parsed.exempt_tools)) {
    return null;
  }
  const out = new Set();
  for (const item of parsed.exempt_tools) {
    if (typeof item !== 'string') return null;
    const trimmed = item.trim();
    if (trimmed) out.add(trimmed);
  }
  return out;
}

export function createPolicyResolver({
  stateDir = null,
  policyPath = null,
  defaultPolicyPath = DEFAULT_POLICY_FILE,
} = {}) {
  const explicitPolicy = policyPath ? path.resolve(policyPath) : null;
  const resolvedStateDir = typeof stateDir === 'string' && stateDir.trim() ? path.resolve(stateDir.trim()) : null;
  const dynamicDir = !explicitPolicy && resolvedStateDir ? path.join(resolvedStateDir, 'antileak') : null;
  const dynamicPolicy = dynamicDir ? path.join(dynamicDir, 'policy.json') : null;

  let cacheEntry = null; // { targetPath, ino, mtimeMs, ctimeMs, size, parsed, exemptTools }

  function validateAndReadFile(targetPath, { enforcePosixPrivate = true, allowMissingFallback = true } = {}) {
    if (dynamicDir && targetPath === dynamicPolicy) {
      try {
        const dirStat = fs.lstatSync(dynamicDir);
        if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
          cacheEntry = null;
          return {
            ok: false,
            isCustom: true,
            policyPath: targetPath,
            exemptTools: new Set(),
            reason: 'Anti-leak state directory must be an ordinary non-linked directory (fail-closed).',
          };
        }
      } catch (err) {
        if (err?.code === 'ENOENT' || err?.code === 'ENOTDIR') {
          cacheEntry = null;
          return {
            ok: true,
            isCustom: false,
            policyPath: defaultPolicyPath,
            exemptTools: new Set(DEFAULT_EXEMPT_TOOLS),
            reason: null,
          };
        }
        cacheEntry = null;
        return {
          ok: false,
          isCustom: true,
          policyPath: targetPath,
          exemptTools: new Set(),
          reason: 'Unable to inspect anti-leak state directory (fail-closed).',
        };
      }
    }

    const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0) | (fs.constants.O_NONBLOCK || 0);
    let fd;
    try {
      fd = fs.openSync(targetPath, flags);
    } catch (err) {
      cacheEntry = null;
      if (allowMissingFallback && err?.code === 'ENOENT') {
        return {
          ok: true,
          isCustom: false,
          policyPath: defaultPolicyPath,
          exemptTools: new Set(DEFAULT_EXEMPT_TOOLS),
          reason: null,
        };
      }
      return {
        ok: false,
        isCustom: true,
        policyPath: targetPath,
        exemptTools: new Set(),
        reason: err?.code === 'ELOOP'
          ? 'Custom anti-leak policy file must not be a symbolic link (fail-closed).'
          : 'Unable to open custom anti-leak policy file (fail-closed).',
      };
    }

    try {
      const st = fs.fstatSync(fd);
      if (!st.isFile() || st.nlink !== 1 || st.size > MAX_POLICY_BYTES) {
        cacheEntry = null;
        return {
          ok: false,
          isCustom: true,
          policyPath: targetPath,
          exemptTools: new Set(),
          reason: 'Custom anti-leak policy file must be a single-link regular file <= 128 KiB (fail-closed).',
        };
      }
      if (enforcePosixPrivate && process.platform !== 'win32') {
        if (typeof process.getuid === 'function' && st.uid !== process.getuid()) {
          cacheEntry = null;
          return {
            ok: false,
            isCustom: true,
            policyPath: targetPath,
            exemptTools: new Set(),
            reason: 'Custom anti-leak policy file has an untrusted owner (fail-closed).',
          };
        }
        if ((st.mode & 0o077) !== 0) {
          cacheEntry = null;
          return {
            ok: false,
            isCustom: true,
            policyPath: targetPath,
            exemptTools: new Set(),
            reason: 'Custom anti-leak policy file permissions must restrict access to owner only (0600, fail-closed).',
          };
        }
      }

      if (
        cacheEntry
        && cacheEntry.targetPath === targetPath
        && cacheEntry.ino === st.ino
        && cacheEntry.mtimeMs === st.mtimeMs
        && cacheEntry.ctimeMs === st.ctimeMs
        && cacheEntry.size === st.size
      ) {
        return {
          ok: true,
          isCustom: targetPath === dynamicPolicy,
          policyPath: targetPath,
          exemptTools: new Set(cacheEntry.exemptTools),
          reason: null,
        };
      }

      const rawText = fs.readFileSync(fd, 'utf8');
      let parsed;
      try {
        parsed = JSON.parse(rawText);
      } catch {
        cacheEntry = null;
        return {
          ok: false,
          isCustom: true,
          policyPath: targetPath,
          exemptTools: new Set(),
          reason: 'Custom anti-leak policy file contains invalid JSON (fail-closed).',
        };
      }
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        cacheEntry = null;
        return {
          ok: false,
          isCustom: true,
          policyPath: targetPath,
          exemptTools: new Set(),
          reason: 'Custom anti-leak policy root must be a JSON object (fail-closed).',
        };
      }
      const exemptTools = extractExemptTools(parsed);
      if (!exemptTools) {
        cacheEntry = null;
        return {
          ok: false,
          isCustom: true,
          policyPath: targetPath,
          exemptTools: new Set(),
          reason: 'Custom anti-leak policy exempt_tools field is invalid (fail-closed).',
        };
      }
      cacheEntry = {
        targetPath,
        ino: st.ino,
        mtimeMs: st.mtimeMs,
        ctimeMs: st.ctimeMs,
        size: st.size,
        parsed,
        exemptTools,
      };
      return {
        ok: true,
        isCustom: targetPath === dynamicPolicy,
        policyPath: targetPath,
        exemptTools: new Set(exemptTools),
        reason: null,
      };
    } finally {
      try { fs.closeSync(fd); } catch {}
    }
  }

  function resolvePolicy() {
    if (explicitPolicy) {
      return validateAndReadFile(explicitPolicy, {
        enforcePosixPrivate: false,
        allowMissingFallback: false,
      });
    }
    if (dynamicPolicy) {
      return validateAndReadFile(dynamicPolicy, {
        enforcePosixPrivate: true,
        allowMissingFallback: true,
      });
    }
    return {
      ok: true,
      isCustom: false,
      policyPath: defaultPolicyPath,
      exemptTools: new Set(DEFAULT_EXEMPT_TOOLS),
      reason: null,
    };
  }

  function getExemptTools() {
    const resolved = resolvePolicy();
    if (!resolved.ok) return new Set();
    return resolved.exemptTools;
  }

  return Object.freeze({
    resolvePolicy,
    getExemptTools,
  });
}

export function createAntileakEngineRunner({
  pythonPath = process.env.LOOMWARD_PYTHON_BIN?.trim() || (process.platform === 'win32' ? 'python' : 'python3'),
  checkScriptPath = DEFAULT_CHECK_SCRIPT,
  policyPath = null,
  stateDir = null,
  cachePath,
  timeoutMs = 5000,
} = {}) {
  const policyResolver = createPolicyResolver({ stateDir, policyPath });
  const resolvedCache = cachePath
    ? path.resolve(cachePath)
    : (typeof stateDir === 'string' && stateDir.trim()
        ? path.join(path.resolve(stateDir.trim()), 'antileak', 'private-repos.json')
        : '');
  const boundedTimeoutMs = Number.isFinite(Number(timeoutMs)) ? Math.max(500, Math.trunc(Number(timeoutMs))) : 5000;
  const activeChildren = new Set();
  let closed = false;

  function inspectCacheHealth() {
    if (!resolvedCache) {
      return { status: 'missing', expiresAt: null, ageSec: null, sourceCount: 0, patternCount: 0 };
    }
    let fd;
    try {
      fd = fs.openSync(resolvedCache, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
    } catch (err) {
      return {
        status: err?.code === 'ENOENT' ? 'missing' : 'error',
        expiresAt: null,
        ageSec: null,
        sourceCount: 0,
        patternCount: 0,
      };
    }
    try {
      const st = fs.fstatSync(fd);
      if (!st.isFile() || st.size > 4 * 1024 * 1024) {
        return { status: 'error', expiresAt: null, ageSec: null, sourceCount: 0, patternCount: 0 };
      }
      const parsed = JSON.parse(fs.readFileSync(fd, 'utf8'));
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed) || parsed.status === 'error') {
        return { status: 'error', expiresAt: null, ageSec: null, sourceCount: 0, patternCount: 0 };
      }
      const nowSec = Math.floor(Date.now() / 1000);
      const hasExp = typeof parsed.expires_at === 'number' && Number.isFinite(parsed.expires_at);
      const hasGen = typeof parsed.generated_at === 'number' && Number.isFinite(parsed.generated_at);
      const fresh = hasExp && nowSec <= parsed.expires_at;
      return {
        status: fresh ? 'fresh' : hasGen ? 'stale' : 'error',
        expiresAt: hasExp ? new Date(parsed.expires_at * 1000).toISOString() : null,
        ageSec: hasGen ? Math.max(0, nowSec - Math.floor(parsed.generated_at)) : null,
        sourceCount: Array.isArray(parsed.sources) ? parsed.sources.length : 0,
        patternCount: Array.isArray(parsed.patterns) ? parsed.patterns.length : 0,
      };
    } catch {
      return { status: 'error', expiresAt: null, ageSec: null, sourceCount: 0, patternCount: 0 };
    } finally {
      try { fs.closeSync(fd); } catch {}
    }
  }

  function inspectText(text, { signal } = {}) {
    if (closed) {
      return Promise.resolve(validateContentInspectVerdict({
        protocolVersion: 1,
        decision: 'block',
        categories: ['antileak.fail_closed'],
        ruleId: 'ANTILEAK-CLOSED',
        failClosed: true,
        reason: 'Anti-leak engine runner is closed (fail-closed).',
      }, { stage: 'input' }));
    }
    if (signal?.aborted) {
      return Promise.resolve(validateContentInspectVerdict({
        protocolVersion: 1,
        decision: 'block',
        categories: ['antileak.fail_closed'],
        ruleId: 'ANTILEAK-CANCELLED',
        failClosed: true,
        reason: 'Anti-leak inspection cancelled before completion (fail-closed).',
      }, { stage: 'input' }));
    }
    if (!resolvedCache) {
      return Promise.resolve(validateContentInspectVerdict({
        protocolVersion: 1,
        decision: 'block',
        categories: ['antileak.fail_closed'],
        ruleId: 'ANTILEAK-CACHE-UNCONFIGURED',
        failClosed: true,
        reason: 'Anti-leak private repository cache path is not configured (fail-closed).',
      }, { stage: 'input' }));
    }

    const activePolicy = policyResolver.resolvePolicy();
    if (!activePolicy.ok) {
      return Promise.resolve(validateContentInspectVerdict({
        protocolVersion: 1,
        decision: 'block',
        categories: ['antileak.fail_closed'],
        ruleId: 'ANTILEAK-POLICY-ERROR',
        failClosed: true,
        reason: activePolicy.reason || 'Custom anti-leak policy file failed security validation (fail-closed).',
      }, { stage: 'input' }));
    }

    const inputText = typeof text === 'string' ? text : '';
    const inputBytes = Buffer.from(inputText, 'utf8');
    if (inputBytes.length > MAX_INPUT_BYTES) {
      return Promise.resolve(validateContentInspectVerdict({
        protocolVersion: 1,
        decision: 'block',
        categories: ['antileak.fail_closed'],
        ruleId: 'ANTILEAK-INPUT-TOO-LARGE',
        failClosed: true,
        reason: 'Tool payload exceeds offline anti-leak inspection budget (1 MiB).',
      }, { stage: 'input' }));
    }

    return new Promise(resolve => {
      let settled = false;
      let stdout = '';
      let stderr = '';
      let stdoutBytes = 0;
      let stderrBytes = 0;
      const outDecoder = new StringDecoder('utf8');
      const errDecoder = new StringDecoder('utf8');
      let child = null;
      let timer = null;

      const killChild = () => {
        if (!child) return;
        activeChildren.delete(child);
        killProcessTree(child);
      };

      const finish = verdict => {
        if (settled) return;
        settled = true;
        if (timer) clearTimeout(timer);
        if (child) activeChildren.delete(child);
        if (signal && onAbort) signal.removeEventListener('abort', onAbort);
        resolve(validateContentInspectVerdict(verdict, { stage: 'input' }));
      };

      const onAbort = () => {
        killChild();
        finish({
          protocolVersion: 1,
          decision: 'block',
          categories: ['antileak.fail_closed'],
          ruleId: 'ANTILEAK-CANCELLED',
          failClosed: true,
          reason: 'Anti-leak inspection cancelled before completion (fail-closed).',
        });
      };
      if (signal?.aborted) {
        onAbort();
        return;
      }
      if (signal) signal.addEventListener('abort', onAbort, { once: true });

      timer = setTimeout(() => {
        killChild();
        finish({
          protocolVersion: 1,
          decision: 'block',
          categories: ['antileak.fail_closed'],
          ruleId: 'ANTILEAK-TIMEOUT',
          failClosed: true,
          reason: `Offline anti-leak engine timed out after ${boundedTimeoutMs}ms (fail-closed).`,
        });
      }, boundedTimeoutMs);
      timer.unref?.();

      try {
        // Strictly offline: never pass --net; -B prevents bytecode pollution; shell: false; zero host credentials in env.
        child = spawn(pythonPath, ['-B', checkScriptPath, 'content'], {
          shell: false,
          detached: process.platform !== 'win32',
          windowsHide: true,
          env: sanitizedChildEnv({ policyPath: activePolicy.policyPath, cachePath: resolvedCache }),
          stdio: ['pipe', 'pipe', 'pipe'],
        });
        activeChildren.add(child);
      } catch {
        finish({
          protocolVersion: 1,
          decision: 'block',
          categories: ['antileak.fail_closed'],
          ruleId: 'ANTILEAK-SPAWN-ERROR',
          failClosed: true,
          reason: 'Offline anti-leak engine failed to launch (fail-closed).',
        });
        return;
      }

      child.stdin.on('error', () => {});
      child.stdout.on('data', chunk => {
        if (stdoutBytes >= MAX_OUTPUT_BYTES) return;
        const slice = chunk.length > MAX_OUTPUT_BYTES - stdoutBytes
          ? chunk.subarray(0, MAX_OUTPUT_BYTES - stdoutBytes)
          : chunk;
        stdoutBytes += slice.length;
        stdout += outDecoder.write(slice);
      });
      child.stderr.on('data', chunk => {
        if (stderrBytes >= MAX_OUTPUT_BYTES) return;
        const slice = chunk.length > MAX_OUTPUT_BYTES - stderrBytes
          ? chunk.subarray(0, MAX_OUTPUT_BYTES - stderrBytes)
          : chunk;
        stderrBytes += slice.length;
        stderr += errDecoder.write(slice);
      });
      child.on('error', () => {
        finish({
          protocolVersion: 1,
          decision: 'block',
          categories: ['antileak.fail_closed'],
          ruleId: 'ANTILEAK-SPAWN-ERROR',
          failClosed: true,
          reason: 'Offline anti-leak engine process failed (fail-closed).',
        });
      });
      child.on('close', code => {
        if (process.platform !== 'win32' && Number.isInteger(child?.pid) && child.pid > 0) {
          try { process.kill(-child.pid, 'SIGKILL'); } catch {}
        }
        stdout += outDecoder.end();
        stderr += errDecoder.end();
        const status = stdout.trim().split(/\s+/)[0] || '';
        if (code === 0 && status === 'pass') {
          finish({
            protocolVersion: 1,
            decision: 'allow',
            categories: [],
          });
          return;
        }
        if (status === 'violation') {
          const classified = classifyViolationFromStderr(stderr);
          finish({
            protocolVersion: 1,
            decision: 'block',
            categories: ['antileak.violation'],
            ruleId: classified.ruleId,
            failClosed: false,
            reason: classified.reason,
          });
          return;
        }
        const isCacheStale = /过期|缺失|缓存/.test(stderr);
        finish({
          protocolVersion: 1,
          decision: 'block',
          categories: ['antileak.fail_closed'],
          ruleId: isCacheStale ? 'ANTILEAK-CACHE-STALE' : 'ANTILEAK-ENGINE-ERROR',
          failClosed: true,
          reason: isCacheStale
            ? 'Offline anti-leak private repository cache is missing or expired (fail-closed).'
            : 'Offline anti-leak engine returned an internal verification error (fail-closed).',
        });
      });

      child.stdin.end(inputBytes);
    });
  }

  async function close() {
    closed = true;
    for (const proc of [...activeChildren]) {
      activeChildren.delete(proc);
      killProcessTree(proc);
    }
  }

  return Object.freeze({
    inspectText,
    inspectCacheHealth,
    resolvePolicy: policyResolver.resolvePolicy,
    getExemptTools: policyResolver.getExemptTools,
    close,
    get policyPath() {
      return policyResolver.resolvePolicy().policyPath;
    },
    cachePath: resolvedCache,
  });
}
