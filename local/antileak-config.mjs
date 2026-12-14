// SPDX-License-Identifier: AGPL-3.0-only
// This file is part of LoomWard (织盾) and is licensed under GNU AGPLv3 with Additional Terms (see LICENSE and LICENSE-ADDITIONAL_TERMS-zh-CN.md; ref: LICENSE-ADDITIONAL_TERMS-en.md).
// Safe out-of-workspace configuration, cache health telemetry, and offline dry-run / doctor helpers for @loomward/plugin-antileak (R1-R7).
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { execFile, spawn } from 'node:child_process';
import { StringDecoder } from 'node:string_decoder';
import { isIpLiteralVersion } from '../packages/shared/src/index.mjs';
import { redactSecretsFromText } from './mcp-registry.mjs';
import {
  assertConfigOutsideWorkspace,
  hasSymlinkComponent,
  loadWorkspaceRootsFromStateConfig,
} from './capabilities.mjs';
import { assertPrivateFile, assertPrivateState } from './host-safety.mjs';
import { refreshPrivateCacheNode } from './antileak-network.mjs';

const MAX_POLICY_BYTES = 128 * 1024;
const MAX_CACHE_BYTES = 4 * 1024 * 1024;
const MAX_LIST_ITEMS = 64;
const MAX_ITEM_CHARS = 256;
const MAX_REGEX_QUANTIFIER = 128;
const MAX_DRY_RUN_BYTES = 256 * 1024;
const MAX_CHILD_OUTPUT_BYTES = 32 * 1024;
const DEFAULT_TTL_SECONDS = 28800;
const DEFAULT_RESOLVE_TTL_SECONDS = 86400;
const DEFAULT_PYTHON_BIN = process.platform === 'win32' ? 'python' : 'python3';

export const TRUSTED_CNB_API_ORIGINS = Object.freeze(['https://api.cnb.cool']);
const TRUSTED_CNB_API_SET = new Set(TRUSTED_CNB_API_ORIGINS);

export const DEFAULT_EXEMPT_TOOLS = Object.freeze([
  'computer_context',
  'command_status',
  'stop_command',
]);

export const ANTILEAK_RULES_CATALOG = Object.freeze([
  Object.freeze({
    id: 'R1',
    name: '动态私有仓名拦截',
    stage: 'content / commit / push',
    controlField: 'expectedOwners / privateCacheTtl / resolveBudget',
    summary: '依据本机 private-repos.json 动态名单与归属者清单拦截未脱敏私有仓名；缓存缺失或过期强制 fail-closed。',
  }),
  Object.freeze({
    id: 'R2',
    name: '敏感模式与术语正则',
    stage: 'content / commit / push',
    controlField: 'forbiddenPatterns',
    summary: '匹配 forbidden_patterns 正则规则并结合高熵 Base64 启发式过滤图片/音频内嵌误报。',
  }),
  Object.freeze({
    id: 'R3',
    name: 'Agent 合著与提交规范守卫',
    stage: 'commit',
    controlField: 'commit hook',
    summary: '确保提交消息包含清晰的 Co-authored-by 协作签名与提交者追溯信息。',
  }),
  Object.freeze({
    id: 'R4',
    name: '动态业务标识与 Push 内容重审',
    stage: 'commit / push',
    controlField: 'resignExempt',
    summary: '对私有种子提取的 patterns 正则及待推送提交新增行实施全量复扫，支持 patch-id 重签豁免开关。',
  }),
  Object.freeze({
    id: 'R5',
    name: 'Agent 分支前缀保护',
    stage: 'push',
    controlField: 'agentBranchPrefixes',
    summary: '阻止向 claude/、codex/、chatgpt/ 等自动分支前缀直接推送未经审查或含敏感信息的提交。',
  }),
  Object.freeze({
    id: 'R6',
    name: '独立 SSH 签名指纹与邮箱校验',
    stage: 'commit / push',
    controlField: 'agentSigningFingerprint / agentProviderEmails',
    summary: '使用 ssh-keygen -Y 对 gpgsig 密码学验签并比对独立 Signing Key 指纹，同时拦截 Agent 提供商 noreply 邮箱。',
  }),
  Object.freeze({
    id: 'R7',
    name: '凭据与私钥硬拦截',
    stage: 'content / commit / push',
    controlField: 'secretRegexes',
    summary: '强拦截 SSH/RSA 私钥、GitHub/云厂商令牌与 SK 密钥；命中回显强制脱敏至前 8 字符。',
  }),
]);

export function resolveAntileakEnginePaths(repoRoot = path.resolve(import.meta.dirname, '..')) {
  const engineDir = path.join(path.resolve(repoRoot), 'plugins', 'antileak', 'engine');
  return Object.freeze({
    engineDir,
    defaultPolicyPath: path.join(engineDir, 'policy.json'),
    checkScript: path.join(engineDir, 'check.py'),
    doctorScript: path.join(engineDir, 'doctor.py'),
  });
}

function normalizeValidStateDir(stateDir) {
  if (typeof stateDir !== 'string') return '';
  const trimmed = stateDir.trim();
  if (!trimmed || trimmed.includes('\0')) return '';
  return path.resolve(trimmed);
}

export function antileakStateDir(stateDir) {
  const resolved = normalizeValidStateDir(stateDir);
  if (!resolved) throw new Error('A valid stateDir path is required.');
  return path.join(resolved, 'antileak');
}

export function antileakPolicyFilePath(stateDir) {
  return path.join(antileakStateDir(stateDir), 'policy.json');
}

export function antileakCacheFilePath(stateDir) {
  return path.join(antileakStateDir(stateDir), 'private-repos.json');
}

function assertAntileakDir(dir, requirePrivateState) {
  if (requirePrivateState) {
    assertPrivateState(dir);
    return;
  }
  const st = fs.lstatSync(dir);
  if (st.isSymbolicLink() || !st.isDirectory()) {
    throw new Error('Anti-leak state directory must be an ordinary non-linked directory.');
  }
}

function ensureSafeAntileakDirSync(validState, dir, requirePrivateState) {
  if (requirePrivateState) {
    assertPrivateState(validState);
  } else {
    const parentStat = fs.lstatSync(validState, { throwIfNoEntry: false });
    if (parentStat) {
      if (parentStat.isSymbolicLink() || !parentStat.isDirectory()) {
        throw new Error('Anti-leak state directory must be an ordinary non-linked directory.');
      }
    } else if (hasSymlinkComponent(validState)) {
      throw new Error('Anti-leak state directory must be an ordinary non-linked directory.');
    }
  }
  const existingStat = fs.lstatSync(dir, { throwIfNoEntry: false });
  if (existingStat) {
    if (existingStat.isSymbolicLink() || !existingStat.isDirectory()) {
      throw new Error('Anti-leak state directory must be an ordinary non-linked directory.');
    }
  } else {
    fs.mkdirSync(dir, { recursive: !requirePrivateState, mode: 0o700 });
  }
  assertAntileakDir(dir, requirePrivateState);
  if (requirePrivateState && process.platform !== 'win32') fs.chmodSync(dir, 0o700);
}

function isRegularNonSymlinkFileSync(filePath) {
  if (typeof filePath !== 'string' || !filePath.trim()) return false;
  const trimmed = filePath.trim();
  if (trimmed.includes('\0') || !path.isAbsolute(trimmed)) return false;
  const resolved = path.resolve(trimmed);
  if (hasSymlinkComponent(resolved)) return false;
  let fd;
  try {
    fd = fs.openSync(resolved, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0) | (fs.constants.O_NONBLOCK || 0));
    const stat = fs.fstatSync(fd);
    return stat.isFile() && stat.nlink === 1;
  } catch {
    return false;
  } finally {
    if (fd !== undefined) {
      try { fs.closeSync(fd); } catch {}
    }
  }
}

function readJsonNoFollowSync(filePath, maxBytes, { requireOwner = false } = {}) {
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0) | (fs.constants.O_NONBLOCK || 0);
  let fd;
  try {
    fd = fs.openSync(filePath, flags);
  } catch (error) {
    if (error?.code === 'ENOENT') return null;
    throw error;
  }
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile() || stat.nlink !== 1 || stat.size > maxBytes) {
      throw new Error(`Security policy file exceeds size or link invariants: ${path.basename(filePath)}`);
    }
    if (requireOwner) {
      if (process.platform === 'win32') {
        assertPrivateFile(filePath);
      } else {
        if (typeof process.getuid === 'function' && stat.uid !== process.getuid()) {
          throw new Error(`Security policy file has an untrusted owner: ${path.basename(filePath)}`);
        }
        if ((stat.mode & 0o077) !== 0) {
          throw new Error(`Security policy file permissions must restrict access to the owner (0600): ${path.basename(filePath)}`);
        }
      }
    }
    const text = fs.readFileSync(fd, 'utf8');
    const parsed = text.trim() ? JSON.parse(text) : {};
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error(`Expected JSON object in ${path.basename(filePath)}.`);
    }
    return parsed;
  } finally {
    try { fs.closeSync(fd); } catch {}
  }
}

function loadDefaultEnginePolicy() {
  const { defaultPolicyPath } = resolveAntileakEnginePaths();
  try {
    const raw = readJsonNoFollowSync(defaultPolicyPath, MAX_POLICY_BYTES, { requireOwner: false });
    return raw || {};
  } catch {
    return {};
  }
}

function normalizeStringArray(value, fallback = [], { label = 'list', toolNamesOnly = false } = {}) {
  const src = value !== undefined ? value : fallback;
  if (!Array.isArray(src)) {
    throw new Error(`${label} must be an array of strings.`);
  }
  if (src.length > MAX_LIST_ITEMS) {
    throw new Error(`${label} cannot contain more than ${MAX_LIST_ITEMS} entries.`);
  }
  const seen = new Set();
  const out = [];
  for (const item of src) {
    if (typeof item !== 'string') {
      throw new Error(`${label} entries must be strings.`);
    }
    const trimmed = item.trim();
    if (!trimmed) continue;
    if (trimmed.length > MAX_ITEM_CHARS || /[\r\n\0]/.test(trimmed)) {
      throw new Error(`${label} entry exceeds length limit or contains invalid control characters.`);
    }
    if (toolNamesOnly && !/^[A-Za-z0-9._:-]{1,64}$/.test(trimmed)) {
      throw new Error(`Invalid exempt tool identifier: ${trimmed}`);
    }
    if (!seen.has(trimmed)) {
      seen.add(trimmed);
      out.push(trimmed);
    }
  }
  return out;
}

function normalizeBoundedInt(value, fallback, min, max, label) {
  if (value === undefined || value === null || value === '') return fallback;
  const num = Number(value);
  if (!Number.isInteger(num) || num < min || num > max) {
    throw new Error(`${label} must be an integer between ${min} and ${max}.`);
  }
  return num;
}

function normalizeFingerprint(value, fallback = '') {
  const raw = typeof value === 'string' ? value.trim() : typeof fallback === 'string' ? fallback.trim() : '';
  if (!raw) return '';
  if (!/^(?:SHA256:)?[A-Za-z0-9+/=_-]{8,128}$/.test(raw)) {
    throw new Error('Agent signing fingerprint must be empty or a valid SSH SHA256 fingerprint.');
  }
  return raw.startsWith('SHA256:') ? raw : `SHA256:${raw}`;
}

export function normalizeCnbApiUrl(value, fallback = 'https://api.cnb.cool', { allowedOrigins = TRUSTED_CNB_API_ORIGINS } = {}) {
  const candidate = value !== undefined && value !== null ? String(value).trim() : '';
  const raw = candidate || (typeof fallback === 'string' ? fallback.trim() : '');
  if (!raw) return 'https://api.cnb.cool';
  if (/[\u0000-\u001f\u007f]/.test(raw)) {
    throw new Error('cnbApi must not contain control characters.');
  }
  let parsed;
  try {
    parsed = new URL(raw);
  } catch {
    throw new Error('cnbApi must be a valid HTTPS URL.');
  }
  if (parsed.protocol !== 'https:' || parsed.username || parsed.password) {
    throw new Error('cnbApi must use HTTPS without embedded credentials.');
  }
  if (parsed.search || parsed.hash || (parsed.pathname && parsed.pathname !== '/')) {
    throw new Error('cnbApi must be a bare origin without path, query, or fragment.');
  }
  const bareHost = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (!bareHost || bareHost.endsWith('.') || isIpLiteralVersion(bareHost) !== 0) {
    throw new Error('cnbApi must target a trusted CNB API hostname, not an IP literal.');
  }
  const allowedSet = allowedOrigins === TRUSTED_CNB_API_ORIGINS
    ? TRUSTED_CNB_API_SET
    : new Set(allowedOrigins.map(u => new URL(u).origin.toLowerCase()));
  const canonicalOrigin = parsed.origin.toLowerCase();
  if (!allowedSet.has(canonicalOrigin)) {
    throw new Error(`cnbApi origin is not in the trusted CNB API allowlist (${[...allowedSet].join(', ')}).`);
  }
  return canonicalOrigin;
}

function readQuantifierAt(pattern, idx) {
  const ch = pattern[idx];
  if (ch === '*' || ch === '+') {
    const next = pattern[idx + 1] === '?' || pattern[idx + 1] === '+' ? idx + 2 : idx + 1;
    return { kind: ch, unbounded: true, optional: ch === '*', variableMulti: true, min: ch === '+' ? 1 : 0, max: Infinity, end: next };
  }
  if (ch === '?') {
    const next = pattern[idx + 1] === '?' || pattern[idx + 1] === '+' ? idx + 2 : idx + 1;
    return { kind: '?', unbounded: false, optional: true, variableMulti: false, min: 0, max: 1, end: next };
  }
  if (ch === '{') {
    const slice = pattern.slice(idx);
    const match = /^\{(\d+)(?:,(\d*))?\}/.exec(slice);
    if (match) {
      const min = Number(match[1]);
      const hasComma = match[2] !== undefined;
      const max = !hasComma ? min : (match[2] === '' ? Infinity : Number(match[2]));
      const after = idx + match[0].length;
      const end = pattern[after] === '?' || pattern[after] === '+' ? after + 1 : after;
      return {
        kind: '{}',
        unbounded: max === Infinity || max > 4,
        optional: min === 0,
        variableMulti: max > 1 && min !== max,
        min,
        max,
        end,
      };
    }
  }
  return null;
}

const REGEX_SHORTHAND_ESCAPES = new Set(['d', 'D', 'w', 'W', 's', 'S', 'b', 'B', 'A', 'Z']);

function hasDistinctLiteralBranchStarts(branches) {
  if (!Array.isArray(branches) || branches.length < 2) return true;
  const seenStarts = new Set();
  for (const branch of branches) {
    if (!branch.length) return false;
    const first = branch[0];
    if (!first || first.kind !== 'literal' || typeof first.ch !== 'string' || first.optional) {
      return false;
    }
    const key = first.ch.toLowerCase();
    if (seenStarts.has(key)) return false;
    seenStarts.add(key);
  }
  return true;
}

function assertSafeRegexPatternSync(pattern, label, seenGroupNames) {
  if (typeof pattern !== 'string') {
    throw new Error(`${label} entries must be strings.`);
  }
  if (!pattern || pattern.length > MAX_ITEM_CHARS || /[\r\n\0]/.test(pattern)) {
    throw new Error(`${label} pattern must be 1..${MAX_ITEM_CHARS} characters without control characters.`);
  }
  if (/^(?:\^\$|\.\*|\^\.\*\$|\^|\$)$/.test(pattern)) {
    throw new Error(`${label} pattern cannot match the empty string or match all input.`);
  }

  // Structural scan: track escapes, char classes, balanced groups, backrefs, inline global flags,
  // huge quantifiers, duplicate named groups, repeated overlapping alternations, and nested ambiguous quantifiers (ReDoS guardrail).
  let i = 0;
  let inClass = false;
  let classStart = -1;
  const groupStack = [];
  let prevAtomKind = 'none'; // 'none' | 'atom' | 'quantifier' | 'anchor' | 'open'

  const pushGroupToken = tok => {
    const top = groupStack[groupStack.length - 1];
    if (!top) return;
    top.branches[top.branches.length - 1].push(tok);
  };

  while (i < pattern.length) {
    const ch = pattern[i];

    if (ch === '\\') {
      if (i + 1 >= pattern.length) {
        throw new Error(`${label} contains a trailing escape backslash.`);
      }
      const esc = pattern[i + 1];
      if (!inClass && /[1-9]/.test(esc)) {
        throw new Error(`${label} forbids regex backreferences (\\${esc}) to prevent ReDoS.`);
      }
      if (!inClass) {
        const isShorthand = REGEX_SHORTHAND_ESCAPES.has(esc);
        pushGroupToken({
          kind: isShorthand ? 'class' : 'literal',
          ch: isShorthand ? null : esc,
          quantified: false,
          unbounded: false,
          variableMulti: false,
          optional: false,
        });
        prevAtomKind = 'atom';
      }
      i += 2;
      continue;
    }

    if (inClass) {
      if (ch === ']' && i > classStart + 1 && !(i === classStart + 2 && pattern[classStart + 1] === '^')) {
        inClass = false;
        pushGroupToken({
          kind: 'class',
          ch: null,
          quantified: false,
          unbounded: false,
          variableMulti: false,
          optional: false,
        });
        prevAtomKind = 'atom';
      }
      i += 1;
      continue;
    }

    if (ch === '[') {
      inClass = true;
      classStart = i;
      i += 1;
      continue;
    }

    if (ch === '(') {
      let groupStartEnd = i + 1;
      let isLookaround = false;
      if (pattern[i + 1] === '?') {
        const rest = pattern.slice(i);
        if (rest.startsWith('(?P=')) {
          throw new Error(`${label} forbids named backreferences (?P=...) to prevent ReDoS.`);
        }
        const namedMatch = /^\(\?P<([A-Za-z_][A-Za-z0-9_]*)>/.exec(rest);
        if (namedMatch) {
          const gName = namedMatch[1];
          if (seenGroupNames.has(gName)) {
            throw new Error(`${label} contains duplicate named capture group "${gName}".`);
          }
          seenGroupNames.add(gName);
          groupStartEnd = i + namedMatch[0].length;
        } else if (rest.startsWith('(?:')) {
          groupStartEnd = i + 3;
        } else if (rest.startsWith('(?=') || rest.startsWith('(?!')) {
          isLookaround = true;
          groupStartEnd = i + 3;
        } else if (rest.startsWith('(?<=') || rest.startsWith('(?<!')) {
          isLookaround = true;
          groupStartEnd = i + 4;
        } else if (/^\(\?[aiLmsux]+(?:-[imsx]+)?\)/.test(rest)) {
          throw new Error(`${label} forbids inline global flags (?i)/(?m)/(?s)/(?x); use scoped flags (?i:...) instead.`);
        } else {
          const scopedMatch = /^\(\?[aiLmsux]+(?:-[imsx]+)?:/.exec(rest);
          if (scopedMatch) {
            groupStartEnd = i + scopedMatch[0].length;
          } else {
            throw new Error(`${label} contains an unsupported or malformed (?...) group construct.`);
          }
        }
      }
      groupStack.push({
        start: i,
        isLookaround,
        hasUnboundedInner: false,
        hasVariableMultiInner: false,
        hasAlternation: false,
        branches: [[]],
      });
      prevAtomKind = 'open';
      i = groupStartEnd;
      continue;
    }

    if (ch === ')') {
      if (groupStack.length === 0) {
        throw new Error(`${label} contains an unmatched closing parenthesis.`);
      }
      const closed = groupStack.pop();
      const q = readQuantifierAt(pattern, i + 1);
      if (q) {
        if (q.min > MAX_REGEX_QUANTIFIER || (Number.isFinite(q.max) && q.max > MAX_REGEX_QUANTIFIER)) {
          throw new Error(`${label} exceeds maximum regex repeat bound (${MAX_REGEX_QUANTIFIER}).`);
        }
        if (q.max < q.min) {
          throw new Error(`${label} contains an invalid quantifier range {${q.min},${q.max}}.`);
        }
        if (q.unbounded && !closed.isLookaround) {
          if (closed.branches.length > 1 && !hasDistinctLiteralBranchStarts(closed.branches)) {
            throw new Error(`${label} contains repeated overlapping alternation susceptible to catastrophic backtracking (ReDoS).`);
          }
          const hasTrailingTokens = q.end < pattern.length;
          const firstTok = closed.branches[0][0];
          // Check if the group starts with a mandatory non-optional literal/char-class delimiter (e.g. `(?:\.[0-9]+)*`).
          const hasMandatoryPrefix = Boolean(
            firstTok
            && (firstTok.kind === 'literal' || firstTok.kind === 'class')
            && !firstTok.optional
            && !firstTok.unbounded
            && !firstTok.variableMulti
            && !closed.hasAlternation,
          );
          if ((closed.hasUnboundedInner || closed.hasVariableMultiInner) && !hasMandatoryPrefix) {
            // Reject nested ambiguous quantifiers whenever there are trailing tokens/anchors
            // OR when the group has no prefix before the inner quantifier (e.g. `(a+)+`, `(z+){16}$`).
            const noPrefixBeforeRepeat = !firstTok || firstTok.unbounded || firstTok.variableMulti || closed.hasAlternation;
            if (hasTrailingTokens || noPrefixBeforeRepeat) {
              throw new Error(`${label} contains nested quantifiers susceptible to catastrophic backtracking (ReDoS).`);
            }
          }
        }
      }

      const parent = groupStack[groupStack.length - 1];
      if (parent) {
        if (!closed.isLookaround && (closed.hasUnboundedInner || q?.unbounded)) {
          parent.hasUnboundedInner = true;
        }
        if (!closed.isLookaround && (closed.hasVariableMultiInner || q?.variableMulti)) {
          parent.hasVariableMultiInner = true;
        }
        parent.branches[parent.branches.length - 1].push({
          kind: 'group',
          ch: null,
          quantified: Boolean(q),
          unbounded: Boolean(q?.unbounded || (!closed.isLookaround && closed.hasUnboundedInner)),
          variableMulti: Boolean(q?.variableMulti || (!closed.isLookaround && closed.hasVariableMultiInner)),
          optional: Boolean(q?.optional),
        });
      }
      prevAtomKind = q ? 'quantifier' : 'atom';
      i = q ? q.end : i + 1;
      continue;
    }

    if (ch === '|') {
      const top = groupStack[groupStack.length - 1];
      if (top) {
        top.hasAlternation = true;
        top.branches.push([]);
      }
      prevAtomKind = 'open';
      i += 1;
      continue;
    }

    if (ch === '^' || ch === '$') {
      prevAtomKind = 'anchor';
      i += 1;
      continue;
    }

    const q = readQuantifierAt(pattern, i);
    if (q) {
      if (prevAtomKind !== 'atom') {
        throw new Error(`${label} contains a misplaced or stacked quantifier at offset ${i}.`);
      }
      if (q.min > MAX_REGEX_QUANTIFIER || (Number.isFinite(q.max) && q.max > MAX_REGEX_QUANTIFIER)) {
        throw new Error(`${label} exceeds maximum regex repeat bound (${MAX_REGEX_QUANTIFIER}).`);
      }
      if (q.max < q.min) {
        throw new Error(`${label} contains an invalid quantifier range {${q.min},${q.max}}.`);
      }
      const top = groupStack[groupStack.length - 1];
      if (top) {
        if (q.unbounded) top.hasUnboundedInner = true;
        if (q.variableMulti) top.hasVariableMultiInner = true;
        const curBranch = top.branches[top.branches.length - 1];
        const lastTok = curBranch[curBranch.length - 1];
        if (lastTok) {
          lastTok.quantified = true;
          lastTok.unbounded = q.unbounded;
          lastTok.variableMulti = q.variableMulti;
          lastTok.optional = q.optional;
        }
      }
      prevAtomKind = 'quantifier';
      i = q.end;
      continue;
    }

    pushGroupToken({
      kind: ch === '.' ? 'wildcard' : 'literal',
      ch: ch === '.' ? null : ch,
      quantified: false,
      unbounded: false,
      variableMulti: false,
      optional: false,
    });
    prevAtomKind = 'atom';
    i += 1;
  }

  if (inClass) {
    throw new Error(`${label} contains an unclosed character class "[".`);
  }
  if (groupStack.length > 0) {
    throw new Error(`${label} contains an unclosed parenthesis "(".`);
  }
}

function assertSafeRegexListSync(patterns, label, seenGroupNames = new Set()) {
  if (!Array.isArray(patterns)) {
    throw new Error(`${label} must be an array of strings.`);
  }
  if (patterns.length > MAX_LIST_ITEMS) {
    throw new Error(`${label} cannot contain more than ${MAX_LIST_ITEMS} entries.`);
  }
  for (const pat of patterns) {
    assertSafeRegexPatternSync(pat, label, seenGroupNames);
  }
}

export function normalizeAntileakPolicy(rawInput = {}, existing = {}, stateDir = '') {
  const defaults = loadDefaultEnginePolicy();
  const base = { ...defaults, ...existing };
  const input = rawInput && typeof rawInput === 'object' && !Array.isArray(rawInput) ? rawInput : {};

  const forbiddenPatterns = normalizeStringArray(
    input.forbiddenPatterns ?? input.forbidden_patterns,
    base.forbidden_patterns || [],
    { label: 'forbiddenPatterns' },
  );
  const secretRegexes = normalizeStringArray(
    input.secretRegexes ?? input.secret_regexes,
    base.secret_regexes || [],
    { label: 'secretRegexes' },
  );
  // Enforce synchronous regex length, syntax, cross-list unique named groups, and ReDoS guardrails across both camelCase and snake_case inputs.
  const seenGroupNames = new Set();
  assertSafeRegexListSync(forbiddenPatterns, 'forbiddenPatterns', seenGroupNames);
  assertSafeRegexListSync(secretRegexes, 'secretRegexes', seenGroupNames);

  const agentBranchPrefixes = normalizeStringArray(
    input.agentBranchPrefixes ?? input.agent_branch_prefixes,
    base.agent_branch_prefixes || [],
    { label: 'agentBranchPrefixes' },
  );
  const agentProviderEmails = normalizeStringArray(
    input.agentProviderEmails ?? input.agent_provider_emails,
    base.agent_provider_emails || [],
    { label: 'agentProviderEmails' },
  );
  const expectedOwners = normalizeStringArray(
    input.expectedOwners ?? input.expected_owners,
    base.expected_owners || [],
    { label: 'expectedOwners' },
  );
  const resolveIgnore = normalizeStringArray(
    input.resolveIgnore ?? input.resolve_ignore,
    base.resolve_ignore || [],
    { label: 'resolveIgnore' },
  );
  const exemptTools = normalizeStringArray(
    input.exemptTools ?? input.exempt_tools,
    base.exempt_tools || DEFAULT_EXEMPT_TOOLS,
    { label: 'exemptTools', toolNamesOnly: true },
  );

  const agentSigningFingerprint = normalizeFingerprint(
    input.agentSigningFingerprint ?? input.agent_signing_fingerprint,
    base.agent_signing_fingerprint || '',
  );
  const signingInstructionsRaw = input.signingInstructions ?? input.signing_instructions ?? base.signing_instructions ?? '';
  if (typeof signingInstructionsRaw !== 'string' || signingInstructionsRaw.length > 400 || /[\r\n\0]/.test(signingInstructionsRaw)) {
    throw new Error('signingInstructions must be a single concise line up to 400 characters.');
  }
  const privateCacheTtl = normalizeBoundedInt(
    input.privateCacheTtl ?? input.private_cache_ttl,
    Number.isInteger(base.private_cache_ttl) ? base.private_cache_ttl : DEFAULT_TTL_SECONDS,
    300,
    86400,
    'privateCacheTtl',
  );
  const resolveBudget = normalizeBoundedInt(
    input.resolveBudget ?? input.resolve_budget,
    Number.isInteger(base.resolve_budget) ? base.resolve_budget : 30,
    0,
    200,
    'resolveBudget',
  );
  const resolveCacheTtl = normalizeBoundedInt(
    input.resolveCacheTtl ?? input.resolve_cache_ttl,
    Number.isInteger(base.resolve_cache_ttl) ? base.resolve_cache_ttl : DEFAULT_RESOLVE_TTL_SECONDS,
    300,
    604800,
    'resolveCacheTtl',
  );
  const resignExemptRaw = input.resignExempt ?? input.resign_exempt;
  const resignExempt = resignExemptRaw !== undefined
    ? Boolean(resignExemptRaw)
    : (base.resign_exempt !== undefined ? Boolean(base.resign_exempt) : true);
  const cnbApi = normalizeCnbApiUrl(input.cnbApi ?? input.cnb_api, base.cnb_api || 'https://api.cnb.cool');
  const paths = resolveAntileakEnginePaths();
  const validState = normalizeValidStateDir(stateDir);
  const safeCachePath = validState ? antileakCacheFilePath(validState) : '';

  const diskJson = {
    forbidden_patterns: forbiddenPatterns,
    secret_regexes: secretRegexes,
    agent_branch_prefixes: agentBranchPrefixes,
    agent_provider_emails: agentProviderEmails,
    agent_signing_fingerprint: agentSigningFingerprint,
    signing_instructions: signingInstructionsRaw.trim(),
    private_cache: safeCachePath,
    private_cache_ttl: privateCacheTtl,
    expected_owners: expectedOwners,
    resolve_budget: resolveBudget,
    resolve_cache_ttl: resolveCacheTtl,
    resolve_ignore: resolveIgnore,
    resign_exempt: resignExempt,
    exempt_tools: exemptTools,
    cnb_api: cnbApi,
    ...(typeof base.private_seed === 'string' && base.private_seed ? { private_seed: base.private_seed } : {}),
    ...(typeof base.cnb_token_file === 'string' && base.cnb_token_file ? { cnb_token_file: base.cnb_token_file } : {}),
    updated_at: new Date().toISOString(),
  };

  const uiView = {
    forbiddenPatterns,
    secretRegexes,
    agentBranchPrefixes,
    agentProviderEmails,
    agentSigningFingerprint,
    signingInstructions: diskJson.signing_instructions,
    expectedOwners,
    privateCacheTtl,
    resolveBudget,
    resolveCacheTtl,
    resolveIgnore,
    resignExempt,
    exemptTools,
    cnbApi,
    hasCnbTokenFile: isRegularNonSymlinkFileSync(diskJson.cnb_token_file),
    updatedAt: typeof existing.updated_at === 'string' ? existing.updated_at : null,
  };

  return { diskJson, uiView };
}

function emptyCacheHealth(status = 'missing') {
  return {
    status,
    updatedAt: null,
    expiresInSeconds: 0,
    privateCount: 0,
    patternCount: 0,
    ownerCount: 0,
    sources: [],
  };
}

export function readAntileakCacheHealthSync(
  stateDir,
  { workspaceRoots, requirePrivateState = true } = {},
) {
  const validState = normalizeValidStateDir(stateDir);
  if (!validState) {
    return emptyCacheHealth('missing');
  }
  const cachePath = antileakCacheFilePath(validState);
  const roots = workspaceRoots ?? loadWorkspaceRootsFromStateConfig(validState);
  assertConfigOutsideWorkspace(cachePath, roots);
  const dir = antileakStateDir(validState);
  if (fs.existsSync(dir)) {
    assertAntileakDir(dir, requirePrivateState);
  }
  try {
    const raw = readJsonNoFollowSync(cachePath, MAX_CACHE_BYTES, { requireOwner: requirePrivateState });
    if (!raw) {
      return emptyCacheHealth('missing');
    }
    const sources = Array.isArray(raw.sources) ? raw.sources.map(s => String(s)).slice(0, 8) : [];
    const hasGen = typeof raw.generated_at === 'number' && Number.isFinite(raw.generated_at);
    const updatedAt = hasGen
      ? new Date(raw.generated_at * 1000).toISOString()
      : (typeof raw.updated_at === 'string' && Number.isFinite(Date.parse(raw.updated_at))
          ? new Date(Date.parse(raw.updated_at)).toISOString()
          : null);

    // Strictly align with check.py / runner.mjs: status==='error' is always 'error',
    // and only an explicit numeric raw.expires_at >= nowSec is 'fresh' (never synthesize expiration).
    if (raw.status === 'error') {
      return {
        status: 'error',
        updatedAt,
        expiresInSeconds: 0,
        privateCount: 0,
        patternCount: 0,
        ownerCount: 0,
        sources,
      };
    }

    const nowSec = Date.now() / 1000;
    const hasExp = typeof raw.expires_at === 'number' && Number.isFinite(raw.expires_at);
    const expiresInSeconds = hasExp ? Math.max(0, Math.round(raw.expires_at - nowSec)) : 0;
    const status = hasExp && raw.expires_at >= nowSec
      ? 'fresh'
      : (hasExp || hasGen ? 'stale' : 'error');

    // Only expose aggregate counts and non-secret source labels to the UI; never return private repo names or pattern strings.
    return {
      status,
      updatedAt,
      expiresInSeconds,
      privateCount: Array.isArray(raw.private) ? raw.private.length : 0,
      patternCount: Array.isArray(raw.patterns) ? raw.patterns.length : 0,
      ownerCount: Array.isArray(raw.owners) ? raw.owners.length : 0,
      sources,
    };
  } catch {
    return emptyCacheHealth('corrupt');
  }
}

export function readAntileakConfigSync(
  stateDir,
  { workspaceRoots, requirePrivateState = true } = {},
) {
  const validState = normalizeValidStateDir(stateDir);
  const roots = workspaceRoots ?? (validState ? loadWorkspaceRootsFromStateConfig(validState) : []);
  if (!validState) {
    const { uiView } = normalizeAntileakPolicy({}, {}, '');
    return {
      exists: false,
      config: uiView,
      cache: emptyCacheHealth('missing'),
      rules: ANTILEAK_RULES_CATALOG,
      error: null,
    };
  }

  const filePath = antileakPolicyFilePath(validState);
  assertConfigOutsideWorkspace(filePath, roots);
  const dir = antileakStateDir(validState);
  if (fs.existsSync(dir)) {
    assertAntileakDir(dir, requirePrivateState);
  }
  let existing = null;
  let loadError = null;
  try {
    existing = readJsonNoFollowSync(filePath, MAX_POLICY_BYTES, { requireOwner: requirePrivateState });
  } catch (err) {
    loadError = redactSecretsFromText(err?.message || 'Unable to read anti-leak policy.', null, 240);
  }
  let uiView;
  try {
    ({ uiView } = normalizeAntileakPolicy({}, existing || {}, validState));
  } catch (err) {
    loadError = loadError || redactSecretsFromText(err?.message || 'Invalid anti-leak policy on disk.', null, 240);
    ({ uiView } = normalizeAntileakPolicy({}, {}, validState));
  }
  const cache = readAntileakCacheHealthSync(validState, {
    workspaceRoots: roots,
    requirePrivateState,
  });
  return {
    exists: Boolean(existing),
    config: uiView,
    cache,
    rules: ANTILEAK_RULES_CATALOG,
    error: loadError,
  };
}

export function readAntileakExistingDiskPolicySync(
  stateDir,
  { workspaceRoots, requirePrivateState = true } = {},
) {
  const validState = normalizeValidStateDir(stateDir);
  if (!validState) return {};
  const roots = workspaceRoots ?? loadWorkspaceRootsFromStateConfig(validState);
  const filePath = antileakPolicyFilePath(validState);
  assertConfigOutsideWorkspace(filePath, roots);
  const dir = antileakStateDir(validState);
  if (fs.existsSync(dir)) {
    assertAntileakDir(dir, requirePrivateState);
  }
  return readJsonNoFollowSync(filePath, MAX_POLICY_BYTES, { requireOwner: requirePrivateState }) || {};
}

export function writeAntileakConfigSync(
  stateDir,
  patch,
  { workspaceRoots, requirePrivateState = true } = {},
) {
  const validState = normalizeValidStateDir(stateDir);
  if (!validState) {
    throw new Error('stateDir is required to save anti-leak configuration.');
  }
  const roots = workspaceRoots ?? loadWorkspaceRootsFromStateConfig(validState);
  const filePath = antileakPolicyFilePath(validState);
  assertConfigOutsideWorkspace(filePath, roots);
  const dir = antileakStateDir(validState);
  ensureSafeAntileakDirSync(validState, dir, requirePrivateState);

  const existing = readAntileakExistingDiskPolicySync(validState, {
    workspaceRoots: roots,
    requirePrivateState,
  });
  const { diskJson, uiView } = normalizeAntileakPolicy(patch, existing, validState);
  uiView.updatedAt = diskJson.updated_at;

  const tmpPath = path.join(dir, `.tmp-al-policy-${crypto.randomUUID()}.json`);
  const flags = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | (fs.constants.O_NOFOLLOW || 0);
  let fd;
  try {
    fd = fs.openSync(tmpPath, flags, 0o600);
    fs.writeFileSync(fd, JSON.stringify(diskJson, null, 2) + '\n', 'utf8');
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = undefined;
    if (process.platform !== 'win32') fs.chmodSync(tmpPath, 0o600);
    fs.renameSync(tmpPath, filePath);
  } catch (error) {
    if (fd !== undefined) {
      try { fs.closeSync(fd); } catch {}
    }
    try { fs.rmSync(tmpPath, { force: true }); } catch {}
    throw error;
  }

  const cache = readAntileakCacheHealthSync(validState, {
    workspaceRoots: roots,
    requirePrivateState,
  });
  return {
    exists: true,
    config: uiView,
    cache,
    rules: ANTILEAK_RULES_CATALOG,
    error: null,
  };
}

const MINIMAL_PLATFORM_ENV_KEYS = Object.freeze([
  'SystemRoot',
  'WINDIR',
  'PATHEXT',
  'TMPDIR',
  'TEMP',
  'TMP',
  'LC_CTYPE',
]);

const REFRESH_PROXY_ENV_KEYS = Object.freeze([
  'HTTPS_PROXY',
  'https_proxy',
  'HTTP_PROXY',
  'http_proxy',
  'NO_PROXY',
  'no_proxy',
  'ALL_PROXY',
  'all_proxy',
]);

export function buildSanitizedPythonEnv(stateDir, { includeRefreshAuth = false, sourceEnv = process.env } = {}) {
  const { defaultPolicyPath } = resolveAntileakEnginePaths();
  const validState = normalizeValidStateDir(stateDir);
  const policyPath = validState && fs.existsSync(antileakPolicyFilePath(validState))
    ? antileakPolicyFilePath(validState)
    : defaultPolicyPath;
  const cachePath = validState ? antileakCacheFilePath(validState) : '';

  const env = {
    PATH: sourceEnv.PATH || (process.platform === 'win32' ? '' : '/usr/local/bin:/usr/bin:/bin'),
    LANG: sourceEnv.LANG || 'C.UTF-8',
    LC_ALL: sourceEnv.LC_ALL || 'C.UTF-8',
    PYTHONIOENCODING: 'utf-8',
    PYTHONUTF8: '1',
    PYTHONDONTWRITEBYTECODE: '1',
    LOOMWARD_ANTILEAK_POLICY: policyPath,
    LOOMWARD_ANTILEAK_NODE_REFRESH: '1',
    ...(cachePath ? { LOOMWARD_ANTILEAK_CACHE: cachePath } : {}),
  };

  for (const key of MINIMAL_PLATFORM_ENV_KEYS) {
    if (typeof sourceEnv[key] === 'string' && sourceEnv[key]) {
      env[key] = sourceEnv[key];
    }
  }

  if (includeRefreshAuth) {
    for (const [k, v] of Object.entries(sourceEnv)) {
      if (typeof v !== 'string') continue;
      if (
        k === 'HOME'
        || k === 'USERPROFILE'
        || k === 'CNB_TOKEN'
        || k === 'GH_TOKEN'
        || /^GH_TOKEN_\d+$/.test(k)
        || k === 'GUARD_SEED_B64'
        || k === 'GUARD_SEED_JSON'
        || REFRESH_PROXY_ENV_KEYS.includes(k)
        || k.startsWith('LOOMWARD_ANTILEAK_')
      ) {
        env[k] = v;
      } else if (k === 'CNB_API') {
        try {
          env.CNB_API = normalizeCnbApiUrl(v);
        } catch {
          // Drop untrusted CNB_API overrides instead of forwarding credentials to arbitrary hosts.
        }
      }
    }
    // Always re-pin policy and cache paths after env inheritance.
    env.LOOMWARD_ANTILEAK_POLICY = policyPath;
    if (cachePath) env.LOOMWARD_ANTILEAK_CACHE = cachePath;
    else delete env.LOOMWARD_ANTILEAK_CACHE;
  }
  return env;
}

function windowsTaskkillPath() {
  const systemRoot = process.env.SystemRoot || 'C:\\Windows';
  return path.join(systemRoot, 'System32', 'taskkill.exe');
}

function killProcessTree(child) {
  const pid = child?.pid;
  if (!Number.isInteger(pid) || pid <= 0) {
    try { child?.kill('SIGKILL'); } catch {}
    return;
  }
  if (process.platform === 'win32') {
    try {
      execFile(windowsTaskkillPath(), ['/T', '/F', '/PID', String(pid)], { windowsHide: true, timeout: 3000 }, () => {});
    } catch {}
    try { child.kill(); } catch {}
    return;
  }
  let groupKilled = false;
  try {
    process.kill(-pid, 'SIGKILL');
    groupKilled = true;
  } catch {}
  if (!groupKilled) {
    try { child.kill('SIGKILL'); } catch {}
  }
}

export function spawnPythonScript({
  pythonPath = process.env.LOOMWARD_PYTHON_BIN?.trim() || DEFAULT_PYTHON_BIN,
  args,
  stdinText = '',
  env,
  timeoutMs = 8000,
  signal = null,
}) {
  return new Promise(resolve => {
    const startedAt = Date.now();
    if (signal?.aborted) {
      resolve({
        ok: false,
        exitCode: 130,
        timedOut: false,
        aborted: true,
        stdout: '',
        stderr: 'Execution aborted.',
        durationMs: 0,
      });
      return;
    }

    let settled = false;
    let stdout = '';
    let stderr = '';
    let stdoutBytes = 0;
    let stderrBytes = 0;
    const outDec = new StringDecoder('utf8');
    const errDec = new StringDecoder('utf8');
    let child;
    let timer;

    const onAbort = () => {
      killProcessTree(child);
      finish({
        ok: false,
        exitCode: 130,
        timedOut: false,
        aborted: true,
        stdout,
        stderr: stderr || 'Execution aborted.',
      });
    };

    const finish = result => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      if (signal) signal.removeEventListener('abort', onAbort);
      resolve({ ...result, durationMs: Date.now() - startedAt });
    };

    try {
      child = spawn(pythonPath, ['-B', ...args], {
        shell: false,
        detached: process.platform !== 'win32',
        windowsHide: true,
        env,
        stdio: ['pipe', 'pipe', 'pipe'],
      });
    } catch (err) {
      finish({
        ok: false,
        exitCode: 1,
        timedOut: false,
        aborted: false,
        stdout: '',
        stderr: err?.message || `Failed to spawn ${pythonPath}.`,
      });
      return;
    }

    if (signal) {
      if (signal.aborted) {
        onAbort();
        return;
      }
      signal.addEventListener('abort', onAbort, { once: true });
    }

    timer = setTimeout(() => {
      killProcessTree(child);
      finish({
        ok: false,
        exitCode: 124,
        timedOut: true,
        aborted: false,
        stdout,
        stderr: stderr || 'Execution timed out (fail-closed).',
      });
    }, timeoutMs);
    timer.unref?.();

    child.stdin.on('error', () => {});
    child.stdout.on('data', chunk => {
      if (stdoutBytes >= MAX_CHILD_OUTPUT_BYTES) return;
      const slice = chunk.subarray(0, MAX_CHILD_OUTPUT_BYTES - stdoutBytes);
      stdoutBytes += slice.length;
      stdout += outDec.write(slice);
    });
    child.stderr.on('data', chunk => {
      if (stderrBytes >= MAX_CHILD_OUTPUT_BYTES) return;
      const slice = chunk.subarray(0, MAX_CHILD_OUTPUT_BYTES - stderrBytes);
      stderrBytes += slice.length;
      stderr += errDec.write(slice);
    });
    child.on('error', err => {
      finish({
        ok: false,
        exitCode: 1,
        timedOut: false,
        aborted: false,
        stdout,
        stderr: err?.message || 'Python subprocess failed.',
      });
    });
    child.on('close', code => {
      // Ensure any orphaned grandchildren in the detached POSIX process group are cleaned up.
      if (process.platform !== 'win32' && Number.isInteger(child?.pid) && child.pid > 0) {
        try { process.kill(-child.pid, 'SIGKILL'); } catch {}
      }
      stdout += outDec.end();
      stderr += errDec.end();
      finish({
        ok: code === 0,
        exitCode: Number.isInteger(code) ? code : 1,
        timedOut: false,
        aborted: false,
        stdout,
        stderr,
      });
    });

    child.stdin.end(Buffer.from(String(stdinText || ''), 'utf8'));
  });
}

export async function validatePythonRegexList(
  patterns = [],
  { pythonPath, signal = null, timeoutMs = 4000, ignoreCase = false } = {},
) {
  const list = Array.isArray(patterns) ? patterns : [];
  if (!list.length) return;
  assertSafeRegexListSync(list, 'regex');
  const script = [
    'import json, re, sys, time',
    'try:',
    '    import re._parser as sre_parse',
    'except ImportError:',
    '    import sre_parse',
    'payload = json.loads(sys.stdin.read() or "{}")',
    'data = payload.get("patterns", []) if isinstance(payload, dict) else payload',
    'ignore_case = bool(payload.get("ignoreCase", False)) if isinstance(payload, dict) else False',
    'rx_flags = re.I if ignore_case else 0',
    'base_probes = ["a"*28 + "!", "0"*28 + "!", "A"*28 + "!", " "*28 + "!", "ab"*16 + "!", "a_"*16 + "!", "-"*28 + "!"]',
    'REPEAT_OPS = ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT")',
    'def is_unbounded(hi):',
    '    return hi == sre_parse.MAXREPEAT or hi > 4',
    'def unwrap_sub(nodes):',
    '    cur = list(nodes)',
    '    while len(cur) == 1 and str(cur[0][0]) == "SUBPATTERN":',
    '        cur = list(cur[0][1][3])',
    '    return cur',
    'def has_ambiguous_repeat(nodes):',
    '    for op, av in nodes:',
    '        name = str(op)',
    '        if name in REPEAT_OPS:',
    '            lo, hi, sub = av',
    '            if is_unbounded(hi) or (hi > 1 and lo != hi) or has_ambiguous_repeat(sub):',
    '                return True',
    '        elif name == "SUBPATTERN":',
    '            if has_ambiguous_repeat(av[3]):',
    '                return True',
    '        elif name == "BRANCH":',
    '            if any(has_ambiguous_repeat(br) for br in av[1]):',
    '                return True',
    '    return False',
    'def branch_starts_distinct(branches):',
    '    seen = set()',
    '    for br in branches:',
    '        unwrapped = unwrap_sub(br)',
    '        if not unwrapped:',
    '            return False',
    '        op, av = unwrapped[0]',
    '        if str(op) != "LITERAL":',
    '            return False',
    '        key = chr(av).lower()',
    '        if key in seen:',
    '            return False',
    '        seen.add(key)',
    '    return True',
    'def check_ast(nodes, outer_trailing=False):',
    '    seq = list(nodes)',
    '    for idx, (op, av) in enumerate(seq):',
    '        name = str(op)',
    '        has_trailing = outer_trailing or (idx + 1 < len(seq))',
    '        if name in ("GROUPREF", "GROUPREF_EXISTS"):',
    '            return "backreference not permitted"',
    '        if name in REPEAT_OPS:',
    '            lo, hi, sub = av',
    '            if lo > 128 or (hi != sre_parse.MAXREPEAT and hi > 128):',
    '                return "repeat bound exceeds 128"',
    '            if is_unbounded(hi):',
    '                body = unwrap_sub(sub)',
    '                if len(body) == 1 and str(body[0][0]) == "BRANCH":',
    '                    if not branch_starts_distinct(body[0][1][1]):',
    '                        return "repeated overlapping alternation susceptible to catastrophic backtracking (ReDoS)"',
    '                if has_ambiguous_repeat(body):',
    '                    first_op = str(body[0][0]) if body else ""',
    '                    first_av = body[0][1] if body else None',
    '                    is_mandatory_prefix = first_op in ("LITERAL", "IN")',
    '                    first_is_ambig = (not body) or (first_op == "BRANCH") or (first_op in REPEAT_OPS and (is_unbounded(first_av[1]) or (first_av[1] > 1 and first_av[0] != first_av[1]))) or (first_op == "SUBPATTERN" and has_ambiguous_repeat(first_av[3]))',
    '                    if not is_mandatory_prefix and (has_trailing or first_is_ambig):',
    '                        return "nested quantifiers susceptible to catastrophic backtracking (ReDoS)"',
    '            err = check_ast(sub, has_trailing)',
    '            if err: return err',
    '        elif name == "SUBPATTERN":',
    '            err = check_ast(av[3], has_trailing)',
    '            if err: return err',
    '        elif name == "BRANCH":',
    '            for br in av[1]:',
    '                err = check_ast(br, has_trailing)',
    '                if err: return err',
    '        elif name in ("ASSERT", "ASSERT_NOT"):',
    '            err = check_ast(av[1], False)',
    '            if err: return err',
    '    return None',
    'def collect_probe_chars(nodes, out):',
    '    if len(out) >= 8:',
    '        return',
    '    for op, av in nodes:',
    '        name = str(op)',
    '        if name == "LITERAL":',
    '            c = chr(av)',
    '            if c not in out: out.append(c)',
    '        elif name == "IN":',
    '            for sop, sav in av:',
    '                sname = str(sop)',
    '                if sname == "LITERAL":',
    '                    c = chr(sav)',
    '                    if c not in out: out.append(c)',
    '                elif sname == "RANGE":',
    '                    for code in (sav[0], sav[1]):',
    '                        c = chr(code)',
    '                        if c not in out: out.append(c)',
    '                elif sname == "CATEGORY":',
    '                    for c in ("a", "0", " "):',
    '                        if c not in out: out.append(c)',
    '                if len(out) >= 8: return',
    '        elif name == "ANY":',
    '            if "x" not in out: out.append("x")',
    '        elif name in REPEAT_OPS:',
    '            collect_probe_chars(av[2], out)',
    '        elif name == "SUBPATTERN":',
    '            collect_probe_chars(av[3], out)',
    '        elif name == "BRANCH":',
    '            for br in av[1]:',
    '                collect_probe_chars(br, out)',
    '        if len(out) >= 8: return',
    'def build_probes(parsed):',
    '    chars = []',
    '    collect_probe_chars(parsed, chars)',
    '    sentinel = next((s for s in ("!", "~", "@", "#", "\\x07") if s not in chars), "\\x07")',
    '    probes = list(base_probes)',
    '    for c in chars[:6]:',
    '        probes.append(c * 28 + sentinel)',
    '    if len(chars) >= 2:',
    '        probes.append((chars[0] + chars[1]) * 16 + sentinel)',
    '    return probes',
    'for idx, pat in enumerate(data):',
    '    if not isinstance(pat, str) or not pat or len(pat) > 256:',
    '        print(f"{idx}:invalid pattern length", file=sys.stderr)',
    '        sys.exit(2)',
    '    try:',
    '        parsed = sre_parse.parse(pat, rx_flags)',
    '        ast_err = check_ast(parsed)',
    '        if ast_err:',
    '            print(f"{idx}:{ast_err}", file=sys.stderr)',
    '            sys.exit(2)',
    '        rx = re.compile(pat, rx_flags)',
    '        if rx.search("") is not None:',
    '            print(f"{idx}:pattern matches empty string", file=sys.stderr)',
    '            sys.exit(2)',
    '    except re.error as exc:',
    '        print(f"{idx}:{exc}", file=sys.stderr)',
    '        sys.exit(2)',
    '    for probe in build_probes(parsed):',
    '        t0 = time.monotonic()',
    '        rx.search(probe)',
    '        if (time.monotonic() - t0) > 0.05:',
    '            print(f"{idx}:catastrophic backtracking (ReDoS) detected", file=sys.stderr)',
    '            sys.exit(3)',
    'try:',
    '    re.compile("|".join(data), rx_flags)',
    'except re.error as exc:',
    '    print(f"combined:{exc}", file=sys.stderr)',
    '    sys.exit(2)',
  ].join('\n');
  const res = await spawnPythonScript({
    pythonPath,
    args: ['-c', script],
    stdinText: JSON.stringify({ patterns: list, ignoreCase: Boolean(ignoreCase) }),
    env: buildSanitizedPythonEnv(''),
    timeoutMs,
    signal,
  });
  if (!res.ok) {
    if (res.timedOut) {
      throw new Error('Invalid regex pattern: validation timed out (possible ReDoS).');
    }
    const cleanErr = redactSecretsFromText((res.stderr || 'Invalid regular expression syntax.').trim(), null, 180);
    throw new Error(`Invalid regex pattern: ${cleanErr}`);
  }
}

export async function validateAntileakPolicyRegexes(patch, existing = {}, stateDir = '', options = {}) {
  const { diskJson } = normalizeAntileakPolicy(patch, existing, stateDir);
  await validatePythonRegexList(diskJson.forbidden_patterns, { ...options, ignoreCase: true });
  await validatePythonRegexList(diskJson.secret_regexes, { ...options, ignoreCase: false });
  return diskJson;
}

const EXTRA_SECRET_PATTERNS = [
  /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----/g,
  /\b(?:gh[pousr]_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{10,}|glpat-[A-Za-z0-9_-]{10,}|npm_[A-Za-z0-9]{10,}|xox[baprs]-[A-Za-z0-9-]{8,}|AIza[0-9A-Za-z_-]{20,}|AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9_-]{10,})\b/g,
];

function stripHostAbsolutePaths(text) {
  let out = String(text || '');
  // UNC paths \\server\share\...
  out = out.replace(/\\\\[A-Za-z0-9._-]+\\[^\s'"`,;)\]}]+/g, '[path]');
  // Windows drive paths C:\... or C:/...
  out = out.replace(/\b[A-Za-z]:[\\/][^\s'"`,;)\]}]+/g, '[path]');
  // Home-relative paths ~/...
  out = out.replace(/(^|[\s(:：=,'"\[\u3000])~\/[^\s'"`,;)\]}]+/g, '$1[path]');
  // POSIX absolute paths /foo/bar (excluding URLs like https://...)
  out = out.replace(/(^|[\s(:：=,'"\[\u3000])(?<!:\/)\/(?!\/)(?:[A-Za-z0-9._~+-]+\/)*[A-Za-z0-9._~+-]+/g, '$1[path]');
  return out;
}

function scrubSensitiveOutputText(text, { extraSecrets = [], maxLength = 220 } = {}) {
  let out = String(text || '');
  // Strip explicit leak echo suffixes from doctor.py (e.g. "泄露到静态词表: repo1, repo2" / "泄露: regex1")
  out = out.replace(/(泄露(?:到静态词表)?\s*[:：]\s*).+$/u, '$1[已脱敏]');
  for (const secret of extraSecrets) {
    if (typeof secret === 'string' && secret.length >= 3) {
      out = out.replaceAll(secret, '[REDACTED]');
    }
  }
  for (const rx of EXTRA_SECRET_PATTERNS) {
    out = out.replace(rx, '[REDACTED]');
  }
  out = stripHostAbsolutePaths(out);
  return redactSecretsFromText(out, null, maxLength);
}

function loadCacheScrubTermsSync(stateDir, requirePrivateState) {
  const validState = normalizeValidStateDir(stateDir);
  if (!validState) return [];
  try {
    const raw = readJsonNoFollowSync(antileakCacheFilePath(validState), MAX_CACHE_BYTES, { requireOwner: requirePrivateState });
    if (!raw) return [];
    const terms = new Set();
    for (const item of Array.isArray(raw.private) ? raw.private : []) {
      const s = String(item || '').trim();
      if (s.length >= 3) {
        terms.add(s);
        if (s.includes('/')) {
          const repoOnly = s.split('/').slice(1).join('/').trim();
          if (repoOnly.length >= 3) terms.add(repoOnly);
        }
      }
    }
    for (const pat of Array.isArray(raw.patterns) ? raw.patterns : []) {
      const s = String(pat || '').trim();
      if (s.length >= 3) terms.add(s);
    }
    return [...terms].sort((a, b) => b.length - a.length).slice(0, 512);
  } catch {
    return [];
  }
}

export function classifySanitizedDryRunFindings(rawStderr, decision, { timedOut = false, aborted = false } = {}) {
  if (decision === 'pass') return [];
  if (aborted) return ['ANTILEAK-ABORTED: 离线引擎执行已取消（fail-closed）'];
  if (timedOut) return ['ANTILEAK-TIMEOUT: 离线引擎执行超时（fail-closed）'];

  const rawLines = String(rawStderr || '')
    .split(/\r?\n/)
    .map(l => l.trim())
    .filter(Boolean);
  const findings = [];
  const pushUnique = msg => {
    if (!findings.includes(msg) && findings.length < 8) findings.push(msg);
  };

  if (decision === 'error') {
    for (const line of rawLines) {
      if (/私有仓缓存.*过期|已过期/i.test(line)) {
        pushUnique('ANTILEAK-CACHE-STALE: 私有仓缓存已过期（fail-closed）');
      } else if (/私有仓缓存|缺失|损坏/i.test(line)) {
        pushUnique('ANTILEAK-CACHE-ERROR: 私有仓缓存缺失或损坏（fail-closed）');
      } else if (/无法读取策略|policy/i.test(line)) {
        pushUnique('ANTILEAK-POLICY-ERROR: 无法读取策略文件（fail-closed）');
      } else if (/非法正则|patterns/i.test(line)) {
        pushUnique('ANTILEAK-R4-CONFIG-ERROR: 动态业务标识正则配置无效（fail-closed）');
      } else {
        pushUnique('ANTILEAK-ENGINE-ERROR: 离线引擎内部校验失败（fail-closed）');
      }
    }
    if (!findings.length) {
      pushUnique('ANTILEAK-ENGINE-ERROR: 离线引擎内部校验失败（fail-closed）');
    }
    return findings;
  }

  const ruleMessages = {
    1: 'ANTILEAK-R1: 命中动态私有仓名拦截规则（仓名已脱敏）',
    2: 'ANTILEAK-R2: 命中敏感模式与术语正则规则（原文已脱敏）',
    3: 'ANTILEAK-R3: 命中提交协作签名规范',
    4: 'ANTILEAK-R4: 命中动态业务标识正则规则（规则与原文已脱敏）',
    5: 'ANTILEAK-R5: 命中 Agent 分支前缀保护规则',
    6: 'ANTILEAK-R6: 命中 SSH 签名指纹或提供商邮箱规则',
    7: 'ANTILEAK-R7: 命中凭据或私钥拦截规则（原文已脱敏）',
  };

  for (const line of rawLines) {
    const tagMatch = /^(?:[✘✗x]\s*)?\[R([1-7])\]/.exec(line);
    if (tagMatch) {
      pushUnique(ruleMessages[tagMatch[1]]);
    } else if (/^SECRET:|凭据已脱敏|\bANTILEAK-R7\b/i.test(line)) {
      pushUnique(ruleMessages[7]);
    } else if (/私有仓名|\bANTILEAK-R1\b/i.test(line)) {
      pushUnique(ruleMessages[1]);
    } else if (/业务标识|\bANTILEAK-R4\b/i.test(line)) {
      pushUnique(ruleMessages[4]);
    } else if (/^R5:|Agent\s*分支|\bANTILEAK-R5\b/i.test(line)) {
      pushUnique(ruleMessages[5]);
    } else if (/SSH\s*签名|未签名提交|noreply|\bANTILEAK-R6\b/i.test(line)) {
      pushUnique(ruleMessages[6]);
    } else if (/Co-authored-by|\bANTILEAK-R3\b/i.test(line)) {
      pushUnique(ruleMessages[3]);
    } else {
      pushUnique(ruleMessages[2]);
    }
  }
  if (!findings.length) {
    pushUnique('ANTILEAK-R1-R7: 命中离线防泄漏护栏规则（原文已脱敏）');
  }
  return findings;
}

export async function runAntileakDryRun(
  stateDir,
  { text = '', pythonPath, workspaceRoots, requirePrivateState = true, timeoutMs = 6000, signal = null } = {},
) {
  if (typeof text !== 'string') {
    throw new Error('Dry-run payload text must be a string.');
  }
  const inputBytes = Buffer.byteLength(text, 'utf8');
  if (inputBytes > MAX_DRY_RUN_BYTES) {
    throw new Error('Dry-run payload exceeds 256 KiB budget.');
  }
  const validState = normalizeValidStateDir(stateDir);
  const roots = workspaceRoots ?? (validState ? loadWorkspaceRootsFromStateConfig(validState) : []);
  if (validState) {
    assertConfigOutsideWorkspace(antileakPolicyFilePath(validState), roots);
  }
  const current = readAntileakConfigSync(validState, { workspaceRoots: roots, requirePrivateState });
  const { checkScript } = resolveAntileakEnginePaths();
  const res = await spawnPythonScript({
    pythonPath,
    args: [checkScript, 'content'],
    stdinText: text,
    env: buildSanitizedPythonEnv(validState),
    timeoutMs,
    signal,
  });
  const statusToken = res.stdout.trim().split(/\s+/)[0] || (res.exitCode === 0 ? 'pass' : 'error');
  const decision = (res.timedOut || res.aborted)
    ? 'error'
    : (statusToken === 'pass' ? 'pass' : statusToken === 'violation' ? 'violation' : 'error');
  const findings = classifySanitizedDryRunFindings(res.stderr, decision, {
    timedOut: res.timedOut,
    aborted: res.aborted,
  });
  return {
    decision,
    failClosed: decision === 'error',
    timedOut: res.timedOut,
    aborted: Boolean(res.aborted),
    exitCode: res.exitCode,
    durationMs: res.durationMs,
    bytesInspected: inputBytes,
    findings,
    cache: current.cache,
  };
}

export async function runAntileakDoctor(
  stateDir,
  { pythonPath, workspaceRoots, requirePrivateState = true, timeoutMs = 8000, signal = null } = {},
) {
  const validState = normalizeValidStateDir(stateDir);
  const roots = workspaceRoots ?? (validState ? loadWorkspaceRootsFromStateConfig(validState) : []);
  if (validState) {
    assertConfigOutsideWorkspace(antileakPolicyFilePath(validState), roots);
    const dir = antileakStateDir(validState);
    if (fs.existsSync(dir)) {
      assertAntileakDir(dir, requirePrivateState);
    }
  }
  const scrubTerms = loadCacheScrubTermsSync(validState, requirePrivateState);
  const { doctorScript } = resolveAntileakEnginePaths();
  const res = await spawnPythonScript({
    pythonPath,
    args: [doctorScript],
    env: buildSanitizedPythonEnv(validState),
    timeoutMs,
    signal,
  });
  const combined = `${res.stdout}\n${res.stderr}`.split(/\r?\n/);
  const checks = [];
  for (const rawLine of combined) {
    const trimmed = rawLine.trim();
    if (!trimmed) continue;
    const match = trimmed.match(/^\[(PASS|WARN|FAIL)\]\s*(.+)$/);
    if (match) {
      const sanitizedMsg = scrubSensitiveOutputText(match[2], { extraSecrets: scrubTerms, maxLength: 220 });
      checks.push({ level: match[1].toLowerCase(), message: sanitizedMsg });
    }
  }
  return {
    ok: res.ok && !checks.some(c => c.level === 'fail'),
    timedOut: Boolean(res.timedOut),
    aborted: Boolean(res.aborted),
    exitCode: res.exitCode,
    durationMs: res.durationMs,
    checks,
    summaryLine: checks.length
      ? `${checks.filter(c => c.level === 'pass').length} PASS · ${checks.filter(c => c.level === 'warn').length} WARN · ${checks.filter(c => c.level === 'fail').length} FAIL`
      : scrubSensitiveOutputText((res.stdout || res.stderr || 'Completed').trim(), { extraSecrets: scrubTerms, maxLength: 160 }),
  };
}

export async function runAntileakRefresh(
  stateDir,
  {
    pythonPath,
    workspaceRoots,
    requirePrivateState = true,
    timeoutMs = 20000,
    signal = null,
    requestJson = null,
    lookupFn = null,
    runGh = null,
    retryDelayMs,
  } = {},
) {
  const validState = normalizeValidStateDir(stateDir);
  if (!validState) {
    throw new Error('stateDir is required to refresh private repository cache.');
  }
  const roots = workspaceRoots ?? loadWorkspaceRootsFromStateConfig(validState);
  const dir = antileakStateDir(validState);
  assertConfigOutsideWorkspace(dir, roots);
  ensureSafeAntileakDirSync(validState, dir, requirePrivateState);

  readAntileakConfigSync(validState, { workspaceRoots: roots, requirePrivateState });
  const env = buildSanitizedPythonEnv(validState, { includeRefreshAuth: true });
  const startedAt = Date.now();
  let ok = false;
  let timedOut = false;
  let aborted = false;
  let rawMessage = '';
  try {
    const res = await refreshPrivateCacheNode({
      policyPath: env.LOOMWARD_ANTILEAK_POLICY,
      cachePath: env.LOOMWARD_ANTILEAK_CACHE,
      env,
      timeoutMs,
      signal,
      requestJson,
      lookupFn,
      runGh,
      ...(retryDelayMs !== undefined ? { retryDelayMs } : {}),
      validatePatterns: pythonPath === null ? null : pats => validatePythonRegexList(pats, { pythonPath }),
    });
    ok = Boolean(res?.ok);
    rawMessage = res?.summary || '';
  } catch (error) {
    aborted = Boolean(signal?.aborted || error?.name === 'AbortError');
    timedOut = !aborted && Boolean(error?.name === 'TimeoutError' || /timed out/i.test(String(error?.message || '')));
    rawMessage = error?.message || String(error);
  }
  const durationMs = Date.now() - startedAt;
  const cache = readAntileakCacheHealthSync(validState, {
    workspaceRoots: roots,
    requirePrivateState,
  });
  const scrubTerms = loadCacheScrubTermsSync(validState, requirePrivateState);
  for (const [k, v] of Object.entries(env)) {
    if ((k === 'CNB_TOKEN' || k === 'GH_TOKEN' || /^GH_TOKEN_\d+$/.test(k)) && typeof v === 'string' && v) {
      scrubTerms.push(v);
    }
  }
  const redactedMsg = scrubSensitiveOutputText(String(rawMessage || '').trim(), { extraSecrets: scrubTerms, maxLength: 400 })
    .split(/\r?\n/)
    .map(l => l.trim())
    .filter(Boolean)
    .slice(0, 3)
    .join(' · ')
    .slice(0, 240);
  return {
    ok,
    timedOut,
    aborted,
    exitCode: ok ? 0 : 1,
    durationMs,
    message: redactedMsg || (ok ? 'Private cache refreshed.' : 'Private cache refresh failed.'),
    cache,
  };
}
