// SPDX-License-Identifier: AGPL-3.0-only
// This file is part of LoomWard (织盾) and is licensed under GNU AGPLv3 with Additional Terms (see LICENSE and LICENSE-ADDITIONAL_TERMS-zh-CN.md; ref: LICENSE-ADDITIONAL_TERMS-en.md).
// Node-native HTTPS refresh & resolver for AntiLeak private repository lists using pinned TLS 1.3 + X25519MLKEM768.
import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import dns from 'node:dns';
import fs from 'node:fs';
import path from 'node:path';
import { promisify } from 'node:util';
import { Agent, EnvHttpProxyAgent, request as undiciRequest } from 'undici';
import { OUTBOUND_TLS_OPTIONS, classifyIpLiteral } from '../packages/shared/src/network-policy.mjs';

const execFileAsync = promisify(execFile);

export const MAX_POLICY_BYTES = 128 * 1024;
export const MAX_SEED_BYTES = 4 * 1024 * 1024;
export const MAX_TOKEN_BYTES = 16 * 1024;
export const MAX_HTTP_BODY_BYTES = 4 * 1024 * 1024;
export const MAX_PAGES = 10;
export const PAGE_SIZE = 100;
export const NEG_TTL_SEC = 86400;

export const TRUSTED_GITHUB_HOSTS = new Set(['api.github.com']);
export const TRUSTED_CNB_HOSTS = new Set(['api.cnb.cool']);

export class AntileakTlsPolicyError extends Error {
  constructor(message) {
    super(message);
    this.name = 'AntileakTlsPolicyError';
    this.fatal = true;
  }
}

export class AntileakFatalError extends Error {
  constructor(message) {
    super(message);
    this.name = 'AntileakFatalError';
    this.fatal = true;
  }
}

export function normalizeCnbApiOrigin(raw) {
  const val = typeof raw === 'string' ? raw.trim() : '';
  if (!val) return 'https://api.cnb.cool';
  let url;
  try {
    url = new URL(val);
  } catch {
    throw new AntileakFatalError('Invalid CNB API URL.');
  }
  if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash) {
    throw new AntileakFatalError('CNB API URL must be a plain HTTPS origin without credentials or query.');
  }
  if (url.pathname !== '/' && url.pathname !== '') {
    throw new AntileakFatalError('CNB API URL must not include a custom path.');
  }
  if (url.port && url.port !== '443') {
    throw new AntileakFatalError('CNB API URL must use the standard HTTPS port (443).');
  }
  const host = url.hostname.toLowerCase();
  if (!TRUSTED_CNB_HOSTS.has(host)) {
    throw new AntileakFatalError(`Untrusted CNB API host "${host}" rejected by allowlist.`);
  }
  return `https://${host}`;
}

export function readTextNoFollowSync(filePath, maxBytes) {
  if (typeof filePath !== 'string' || !filePath.trim() || filePath.includes('\0')) {
    throw new Error('Invalid file path.');
  }
  if (fs.lstatSync(filePath).isSymbolicLink()) {
    throw new Error('Symbolic link rejected.');
  }
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0) | (fs.constants.O_NONBLOCK || 0);
  const fd = fs.openSync(filePath, flags);
  try {
    const st = fs.fstatSync(fd, { bigint: true });
    if (!st.isFile() || st.nlink !== 1n || st.size > BigInt(maxBytes)) {
      throw new Error('Invalid, linked, or oversized file.');
    }
    const buf = Buffer.allocUnsafe(Number(st.size) + 1);
    let total = 0;
    while (total < buf.length) {
      const n = fs.readSync(fd, buf, total, buf.length - total, null);
      if (!n) break;
      total += n;
    }
    if (total > maxBytes) {
      throw new Error('File exceeds maximum allowed size.');
    }
    return buf.subarray(0, total).toString('utf8');
  } finally {
    try { fs.closeSync(fd); } catch {}
  }
}

export function readJsonNoFollowSync(filePath, maxBytes) {
  const parsed = JSON.parse(readTextNoFollowSync(filePath, maxBytes));
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('JSON root must be an object.');
  }
  return parsed;
}

export function writePrivateJsonAtomicSync(targetPath, payload) {
  const abs = path.resolve(targetPath);
  const dir = path.dirname(abs);
  if (fs.existsSync(dir) && fs.lstatSync(dir).isSymbolicLink()) {
    throw new AntileakFatalError('Target directory must not be a symbolic link.');
  }
  if (fs.existsSync(abs) && fs.lstatSync(abs).isSymbolicLink()) {
    throw new AntileakFatalError('Target cache file must not be a symbolic link.');
  }
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  if (process.platform !== 'win32') {
    fs.chmodSync(dir, 0o700);
  }
  const temp = `${abs}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`;
  const flags = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | (fs.constants.O_NOFOLLOW || 0);
  let fd;
  try {
    fd = fs.openSync(temp, flags, 0o600);
    fs.writeFileSync(fd, JSON.stringify(payload), 'utf8');
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = undefined;
    if (process.platform !== 'win32') fs.chmodSync(temp, 0o600);
    fs.renameSync(temp, abs);
  } catch (err) {
    if (fd !== undefined) {
      try { fs.closeSync(fd); } catch {}
    }
    try { fs.unlinkSync(temp); } catch {}
    throw err;
  }
}

function resolveProxyUrlFromEnv(env = process.env) {
  const raw = env.HTTPS_PROXY || env.https_proxy || env.ALL_PROXY || env.all_proxy || '';
  const trimmed = String(raw).trim();
  if (!trimmed) return null;
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new AntileakFatalError('Invalid proxy URL configuration.');
  }
  if ((parsed.protocol !== 'http:' && parsed.protocol !== 'https:') || !parsed.hostname) {
    throw new AntileakFatalError(`Unsupported proxy URL scheme: ${parsed.protocol}`);
  }
  return parsed.href;
}

function shouldBypassNoProxy(hostname, port = '443', env = process.env) {
  const raw = String(env.NO_PROXY || env.no_proxy || '').trim();
  if (!raw) return false;
  const host = String(hostname || '').toLowerCase();
  for (const part of raw.split(',')) {
    let rule = part.trim().toLowerCase();
    if (!rule) continue;
    if (rule === '*') return true;
    if (rule.includes(':') && !rule.startsWith('[')) {
      const idx = rule.lastIndexOf(':');
      const rulePort = rule.slice(idx + 1);
      if (rulePort && rulePort !== String(port)) continue;
      rule = rule.slice(0, idx);
    }
    rule = rule.replace(/^\./, '');
    if (!rule) continue;
    if (host === rule || host.endsWith(`.${rule}`)) return true;
  }
  return false;
}

function isTlsHandshakeFailure(error) {
  const code = String(error?.code || '');
  const msg = String(error?.message || '').toLowerCase();
  return code.startsWith('ERR_TLS_')
    || code.startsWith('ERR_SSL_')
    || msg.includes('tls')
    || msg.includes('ssl')
    || msg.includes('cipher')
    || msg.includes('x25519mlkem768')
    || msg.includes('handshake')
    || msg.includes('certificate');
}

export async function validatePublicHostIps(hostname, lookupFn = null) {
  const resolver = lookupFn ?? ((host, opts) => dns.promises.lookup(host, opts));
  const records = await resolver(hostname, { all: true, verbatim: true });
  const list = Array.isArray(records) ? records : [records];
  const valid = [];
  for (const item of list) {
    const address = typeof item === 'string' ? item : item?.address;
    if (!address || classifyIpLiteral(address) !== 'public') {
      throw new AntileakFatalError(`Private or non-public IP resolved for trusted endpoint: ${hostname}`);
    }
    const family = typeof item === 'object' && Number.isInteger(item.family)
      ? item.family
      : (address.includes(':') ? 6 : 4);
    valid.push({ address, family });
  }
  if (!valid.length) {
    throw new AntileakFatalError(`DNS returned no usable public addresses for ${hostname}`);
  }
  return valid;
}

async function readBoundedResponseJson(body, maxBytes = MAX_HTTP_BODY_BYTES) {
  const chunks = [];
  let total = 0;
  for await (const chunk of body) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > maxBytes) {
      try { body.destroy(); } catch {}
      throw new AntileakFatalError('HTTP response body exceeds size limit.');
    }
    chunks.push(buf);
  }
  const text = Buffer.concat(chunks, total).toString('utf8');
  if (!text.trim()) return null;
  return JSON.parse(text);
}

export async function fetchTrustedJson(
  url,
  {
    headers = {},
    allowedHosts = TRUSTED_GITHUB_HOSTS,
    timeoutMs = 15000,
    signal = null,
    env = process.env,
    lookupFn = null,
  } = {},
) {
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    throw new AntileakFatalError('Invalid request URL.');
  }
  if (parsed.protocol !== 'https:' || parsed.username || parsed.password || (parsed.port && parsed.port !== '443')) {
    throw new AntileakFatalError('Only plain HTTPS (port 443) endpoints are permitted.');
  }
  const host = parsed.hostname.toLowerCase();
  if (!allowedHosts.has(host)) {
    throw new AntileakFatalError(`Host "${host}" is not in the trusted private source allowlist.`);
  }

  const rawProxyUrl = resolveProxyUrlFromEnv(env);
  const proxyUrl = rawProxyUrl && !shouldBypassNoProxy(host, '443', env) ? rawProxyUrl : null;
  let dispatcher;
  if (proxyUrl) {
    dispatcher = new EnvHttpProxyAgent({
      httpsProxy: proxyUrl,
      noProxy: '',
      connect: { ...OUTBOUND_TLS_OPTIONS },
      requestTls: { ...OUTBOUND_TLS_OPTIONS },
      proxyTls: { ...OUTBOUND_TLS_OPTIONS },
    });
  } else {
    const validatedIps = await validatePublicHostIps(host, lookupFn);
    const lookup = (_hostname, opts, cb) => {
      if (typeof opts === 'function') {
        return opts(null, validatedIps[0].address, validatedIps[0].family);
      }
      if (opts?.all) return cb(null, validatedIps);
      return cb(null, validatedIps[0].address, validatedIps[0].family);
    };
    dispatcher = new Agent({
      connect: { ...OUTBOUND_TLS_OPTIONS, lookup },
    });
  }

  try {
    const res = await undiciRequest(parsed.href, {
      method: 'GET',
      headers,
      dispatcher,
      maxRedirections: 0,
      headersTimeout: timeoutMs,
      bodyTimeout: timeoutMs,
      signal,
    });

    if (res.statusCode >= 300 && res.statusCode < 400) {
      try { res.body.destroy(); } catch {}
      throw new AntileakFatalError(`HTTP redirect (${res.statusCode}) refused for trusted private source endpoint.`);
    }

    if (res.statusCode >= 400) {
      let bodyText = '';
      try {
        const chunks = [];
        let bytes = 0;
        for await (const chunk of res.body) {
          const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
          const take = Math.min(buf.length, 65536 - bytes);
          if (take > 0) {
            chunks.push(buf.subarray(0, take));
            bytes += take;
          }
          if (bytes >= 65536) {
            try { res.body.destroy(); } catch {}
            break;
          }
        }
        bodyText = Buffer.concat(chunks, bytes).toString('utf8');
      } catch {}
      return {
        statusCode: res.statusCode,
        headers: res.headers || {},
        bodyText,
        data: null,
      };
    }

    const data = await readBoundedResponseJson(res.body, MAX_HTTP_BODY_BYTES);
    return {
      statusCode: res.statusCode,
      headers: res.headers || {},
      bodyText: '',
      data,
    };
  } catch (error) {
    if (error instanceof AntileakFatalError || error instanceof AntileakTlsPolicyError) {
      throw error;
    }
    if (isTlsHandshakeFailure(error)) {
      throw new AntileakTlsPolicyError(
        `Private source HTTPS failed TLS 1.3 + ${OUTBOUND_TLS_OPTIONS.ecdhCurve} policy check: ${error.message}`,
      );
    }
    throw error;
  } finally {
    await dispatcher.close().catch(() => {});
  }
}

function collectGithubTokens(env = process.env) {
  const numbered = Object.keys(env)
    .filter(k => /^GH_TOKEN_\d+$/.test(k))
    .sort((a, b) => Number(a.split('_').pop()) - Number(b.split('_').pop()));
  const toks = [];
  const seenVal = new Set();
  for (const k of numbered) {
    const v = String(env[k] || '').trim();
    if (v && !seenVal.has(v)) {
      seenVal.add(v);
      toks.push([k, v]);
    }
  }
  const single = String(env.GH_TOKEN || '').trim();
  if (single && single !== 'proxy-injected' && !seenVal.has(single)) {
    toks.push(['GH_TOKEN', single]);
  }
  return toks;
}

function readCnbToken(cnbTokenFile, env = process.env) {
  const envTok = String(env.CNB_TOKEN || '').trim();
  if (envTok) return envTok;
  if (!cnbTokenFile) return null;
  let content;
  try {
    content = readTextNoFollowSync(cnbTokenFile, MAX_TOKEN_BYTES);
  } catch (error) {
    if (error?.code === 'ENOENT') return null;
    throw new AntileakFatalError(`Failed to read CNB token file safely: ${error?.message || error}`);
  }
  const match = content.match(/^Token:[ \t]*(\S+)/m);
  return match ? match[1] : null;
}

async function defaultRunGh(args, { timeoutMs = 40000, signal = null, env = process.env } = {}) {
  try {
    const { stdout } = await execFileAsync('gh', ['api', ...args], {
      shell: false,
      windowsHide: true,
      timeout: timeoutMs,
      maxBuffer: MAX_HTTP_BODY_BYTES,
      encoding: 'utf8',
      signal,
      env,
    });
    return stdout;
  } catch {
    return null;
  }
}

async function ghJson(runGhFn, args, opts) {
  const raw = await runGhFn(args, opts);
  if (typeof raw !== 'string') return null;
  try {
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

async function ghList(runGhFn, reqPath, opts) {
  const out = [];
  const sep = reqPath.includes('?') ? '&' : '?';
  for (let page = 1; page <= MAX_PAGES; page++) {
    const items = await ghJson(
      runGhFn,
      [`${reqPath}${sep}per_page=${PAGE_SIZE}&page=${page}`, '--jq', '[.[]|{name,full_name,private,fork}]'],
      opts,
    );
    if (!Array.isArray(items)) return null;
    out.push(...items);
    if (items.length < PAGE_SIZE) return out;
  }
  return null;
}

function safeSeg(seg) {
  return encodeURIComponent(String(seg));
}

function safeGroupPath(groupPath) {
  const segs = String(groupPath).split('/').filter(Boolean);
  if (!segs.length || segs.some(s => s === '.' || s === '..')) return '';
  return segs.map(safeSeg).join('/');
}

const delay = ms => (ms > 0 ? new Promise(resolve => setTimeout(resolve, ms)) : Promise.resolve());

export async function refreshPrivateCacheNode({
  policyPath,
  cachePath = null,
  seedPath = null,
  env = process.env,
  timeoutMs = 20000,
  perCallTimeoutMs = 15000,
  retryDelayMs = 1000,
  signal = null,
  requestJson = null,
  lookupFn = null,
  runGh = null,
  validatePatterns = null,
} = {}) {
  const mergedSignal = signal && timeoutMs > 0
    ? AbortSignal.any([signal, AbortSignal.timeout(timeoutMs)])
    : (signal || (timeoutMs > 0 ? AbortSignal.timeout(timeoutMs) : undefined));

  let policy;
  try {
    policy = readJsonNoFollowSync(policyPath, MAX_POLICY_BYTES);
  } catch (error) {
    throw new AntileakFatalError(`Failed to read antileak policy: ${error?.message || error}`);
  }

  const effectiveCachePath = cachePath || env.LOOMWARD_ANTILEAK_CACHE || policy.private_cache || '';
  if (!effectiveCachePath) {
    throw new AntileakFatalError('Private repository cache path is not configured.');
  }
  const effectiveSeedPath = String(seedPath ?? env.LOOMWARD_ANTILEAK_SEED ?? policy.private_seed ?? '').trim();
  const expected = [...new Set((policy.expected_owners || []).map(x => String(x).trim()).filter(Boolean))];
  const ttl = Number.isFinite(Number(policy.private_cache_ttl)) ? Math.trunc(Number(policy.private_cache_ttl)) : 300;
  const rawCnbApi = String(env.CNB_API || policy.cnb_api || '').trim();
  const cnbApiBase = normalizeCnbApiOrigin(rawCnbApi);
  const cnbTokenFile = String(policy.cnb_token_file || '').trim();

  const priv = new Set();
  const owners = new Set(expected);
  const covered = new Set();
  const sources = [];
  let patterns = [];
  const tokenOwners = {};
  let cnbGroups = [];

  const callJson = requestJson ?? ((url, opts) => fetchTrustedJson(url, {
    ...opts,
    timeoutMs: perCallTimeoutMs,
    signal: mergedSignal,
    env,
    lookupFn,
  }));
  const runGhFn = runGh ?? ((args, o) => defaultRunGh(args, { timeoutMs: perCallTimeoutMs, signal: mergedSignal, env, ...o }));

  const collectGithub = items => {
    const seen = new Set();
    for (const it of Array.isArray(items) ? items : []) {
      if (!it || typeof it !== 'object' || !it.private || it.fork) continue;
      const full = String(it.full_name || '');
      const slash = full.indexOf('/');
      if (slash <= 0) continue;
      const o = full.slice(0, slash);
      const nm = full.slice(slash + 1);
      priv.add(full);
      priv.add(nm);
      owners.add(o);
      covered.add(o);
      seen.add(o);
    }
    return seen;
  };

  const collectCnb = (groupPath, items) => {
    const seen = new Set();
    for (const it of Array.isArray(items) ? items : []) {
      if (!it || typeof it !== 'object') continue;
      const vis = String(it.visibility_level || it.visibility || '');
      if (vis.toLowerCase() === 'public') continue;
      const nm = String(it.name || '');
      const full = String(it.path || (nm ? `${groupPath}/${nm}` : ''));
      if (!nm || !full) continue;
      priv.add(full);
      priv.add(nm);
      const segs = full.split('/');
      if (segs.length >= 2) priv.add(segs.slice(-2).join('/'));
      for (const o of segs.slice(0, -1)) {
        if (!o) continue;
        owners.add(o);
        covered.add(o);
        seen.add(o);
      }
    }
    return seen;
  };

  // 1) Local seed file or env
  let seedText = null;
  let seedFromFile = false;
  if (effectiveSeedPath) {
    try {
      seedText = readTextNoFollowSync(effectiveSeedPath, MAX_SEED_BYTES);
      seedFromFile = true;
    } catch (error) {
      if (error?.code !== 'ENOENT') {
        throw new AntileakFatalError(`Failed to read seed file safely: ${error?.message || error}`);
      }
    }
  }
  if (seedText === null && String(env.GUARD_SEED_B64 || '').trim()) {
    seedText = Buffer.from(String(env.GUARD_SEED_B64).trim(), 'base64').toString('utf8');
  } else if (seedText === null && String(env.GUARD_SEED_JSON || '').trim()) {
    seedText = String(env.GUARD_SEED_JSON);
  }
  if (seedText !== null) {
    let seedObj;
    try {
      seedObj = JSON.parse(seedText);
    } catch (error) {
      throw new AntileakFatalError(`Failed to parse private seed JSON: ${error?.message || error}`);
    }
    if (!seedObj || typeof seedObj !== 'object' || Array.isArray(seedObj)) {
      throw new AntileakFatalError('Private seed root must be a JSON object.');
    }
    for (const o of (Array.isArray(seedObj.owners) ? seedObj.owners : [])) {
      const s = String(o).trim();
      if (s) { owners.add(s); covered.add(s); }
    }
    for (const p of (Array.isArray(seedObj.private) ? seedObj.private : [])) {
      const s = String(p).trim();
      if (!s) continue;
      priv.add(s);
      const slash = s.indexOf('/');
      if (slash > 0) {
        const o = s.slice(0, slash);
        const nm = s.slice(slash + 1);
        owners.add(o);
        covered.add(o);
        if (nm) priv.add(nm);
      }
    }
    patterns = (Array.isArray(seedObj.patterns) ? seedObj.patterns : []).map(x => String(x));
    if (patterns.length && typeof validatePatterns === 'function') {
      await validatePatterns(patterns);
    }
    sources.push(seedFromFile ? 'seed' : 'seed-env');
  }

  // 2) gh CLI (best-effort)
  const ghLoginRaw = await runGhFn(['user', '--jq', '.login'], { timeoutMs: 40000 });
  const me = typeof ghLoginRaw === 'string' && ghLoginRaw.trim() ? ghLoginRaw.trim() : null;
  if (me) {
    owners.add(me);
    const orgs = await ghJson(runGhFn, ['user/memberships/orgs', '--jq', '[.[]|.organization.login]'], { timeoutMs: 40000 });
    if (Array.isArray(orgs)) {
      for (const o of orgs) {
        if (typeof o === 'string' && o.trim()) owners.add(o.trim());
      }
    }
    const mine = await ghList(runGhFn, 'user/repos?affiliation=owner', { timeoutMs: 40000 });
    if (mine !== null) {
      collectGithub(mine);
      sources.push('gh');
    }
  }
  for (const o of [...owners].sort()) {
    if (!o || o === '.' || o === '..' || (me && o.toLowerCase() === me.toLowerCase())) continue;
    const orgRepos = await ghList(runGhFn, `orgs/${safeSeg(o)}/repos?type=all`, { timeoutMs: 40000 });
    if (orgRepos !== null) {
      collectGithub(orgRepos);
      if (!sources.includes('gh')) sources.push('gh');
    }
  }

  // Helper: retry wrapper honoring fatal TLS / SSRF / redirect / pagination errors immediately.
  async function apiOnce(reqUrl, headers, allowedHosts) {
    try {
      const resp = await callJson(reqUrl, { headers, allowedHosts });
      if (resp.statusCode === 403 || resp.statusCode === 404) {
        const lowerBody = String(resp.bodyText || '').toLowerCase();
        const remaining = String(resp.headers?.['x-ratelimit-remaining'] || '');
        if (resp.statusCode === 403 && (lowerBody.includes('rate limit') || remaining === '0')) {
          return { kind: 'error', value: null };
        }
        return { kind: 'skipped', value: null };
      }
      if (resp.statusCode >= 400) {
        return { kind: 'error', value: null };
      }
      return { kind: 'resolved', value: resp.data };
    } catch (error) {
      if (error?.fatal === true || error instanceof AntileakFatalError || error instanceof AntileakTlsPolicyError) {
        return { kind: 'fatal', value: error.message };
      }
      return { kind: 'error', value: null };
    }
  }

  async function apiRetry(reqUrl, headers, allowedHosts) {
    for (let attempt = 0; attempt < 3; attempt++) {
      const outcome = await apiOnce(reqUrl, headers, allowedHosts);
      if (outcome.kind !== 'error') return outcome;
      if (attempt < 2) await delay(retryDelayMs);
    }
    return { kind: 'error', value: null };
  }

  async function githubPages(reqPath, tok) {
    const out = [];
    const sep = reqPath.includes('?') ? '&' : '?';
    const headers = {
      Authorization: `Bearer ${tok}`,
      Accept: 'application/vnd.github+json',
      'User-Agent': 'loomward-refresh-private',
    };
    for (let page = 1; page <= MAX_PAGES; page++) {
      const url = `https://api.github.com/${reqPath}${sep}per_page=${PAGE_SIZE}&page=${page}`;
      const outcome = await apiRetry(url, headers, TRUSTED_GITHUB_HOSTS);
      if (outcome.kind === 'fatal') return outcome;
      if (outcome.kind !== 'resolved') return { kind: outcome.kind, value: out };
      if (!Array.isArray(outcome.value)) return { kind: 'error', value: out };
      out.push(...outcome.value);
      if (outcome.value.length < PAGE_SIZE) return { kind: 'resolved', value: out };
    }
    return { kind: 'fatal', value: 'GitHub private repository pagination exceeded 1000-item limit; narrow owner scope.' };
  }

  async function cnbPages(reqPath, tok) {
    const out = [];
    const sep = reqPath.includes('?') ? '&' : '?';
    const headers = {
      Authorization: `Bearer ${tok}`,
      accept: 'application/json',
      'User-Agent': 'loomward-refresh-private',
    };
    for (let page = 1; page <= MAX_PAGES; page++) {
      const url = `${cnbApiBase}${reqPath}${sep}page=${page}&page_size=${PAGE_SIZE}`;
      const outcome = await apiRetry(url, headers, TRUSTED_CNB_HOSTS);
      if (outcome.kind === 'fatal') return outcome;
      if (outcome.kind !== 'resolved') return { kind: outcome.kind, value: out };
      const r = outcome.value;
      const items = Array.isArray(r) ? r : (r && typeof r === 'object' ? (r.list || r.items || []) : null);
      if (!Array.isArray(items)) return { kind: 'error', value: out };
      out.push(...items);
      if (items.length < PAGE_SIZE) return { kind: 'resolved', value: out };
    }
    return { kind: 'fatal', value: 'CNB repository pagination exceeded 1000-item limit; narrow group scope.' };
  }

  // 3) GH_TOKEN_n / GH_TOKEN
  const ghTokens = collectGithubTokens(env);
  for (let i = 0; i < ghTokens.length; i++) {
    const idx = i + 1;
    const [envName, tok] = ghTokens[i];
    const seenHere = new Set();
    const userRes = await apiRetry(
      'https://api.github.com/user',
      {
        Authorization: `Bearer ${tok}`,
        Accept: 'application/vnd.github+json',
        'User-Agent': 'loomward-refresh-private',
      },
      TRUSTED_GITHUB_HOSTS,
    );
    if (userRes.kind === 'fatal') throw new AntileakFatalError(`token #${idx}: ${userRes.value}`);
    if (userRes.kind === 'error') throw new AntileakFatalError(`token #${idx} failed /user request.`);
    const login = userRes.kind === 'resolved' && userRes.value && typeof userRes.value === 'object'
      ? userRes.value.login
      : null;
    if (login) owners.add(login);

    const mineRes = await githubPages('user/repos?affiliation=owner', tok);
    if (mineRes.kind === 'fatal') throw new AntileakFatalError(`token #${idx}: ${mineRes.value}`);
    if (mineRes.kind === 'error') throw new AntileakFatalError(`token #${idx} failed enumerating user/repos.`);
    if (mineRes.kind === 'resolved') {
      for (const o of collectGithub(mineRes.value)) seenHere.add(o);
    }

    for (const o of [...owners].sort()) {
      if (!o || o === '.' || o === '..' || (login && o.toLowerCase() === String(login).toLowerCase())) continue;
      const orgRes = await githubPages(`orgs/${safeSeg(o)}/repos?type=all`, tok);
      if (orgRes.kind === 'fatal') throw new AntileakFatalError(`token #${idx}: ${orgRes.value}`);
      if (orgRes.kind === 'error') throw new AntileakFatalError(`token #${idx} failed enumerating org repos.`);
      if (orgRes.kind === 'resolved') {
        for (const ownerName of collectGithub(orgRes.value)) seenHere.add(ownerName);
      }
    }
    tokenOwners[envName] = [...seenHere].sort();
    sources.push(`token${idx}`);
  }

  // 4) CNB platform
  const cnbTok = readCnbToken(cnbTokenFile, env);
  if (cnbTok) {
    const grpRes = await cnbPages('/user/groups', cnbTok);
    if (grpRes.kind === 'fatal') throw new AntileakFatalError(String(grpRes.value));
    if (grpRes.kind !== 'resolved') {
      throw new AntileakFatalError('CNB token configured, but /user/groups enumeration failed.');
    }
    const queue = (grpRes.value || []).filter(g => g && typeof g === 'object' && g.path).map(g => String(g.path));
    const seenPaths = new Set();
    while (queue.length) {
      const gp = queue.shift();
      if (seenPaths.has(gp)) continue;
      const safeGp = safeGroupPath(gp);
      if (!safeGp) continue;
      seenPaths.add(gp);
      for (const seg of gp.split('/')) {
        if (seg) owners.add(seg);
      }
      const subRes = await cnbPages(`/user/groups/${safeGp}`, cnbTok);
      if (subRes.kind === 'fatal') throw new AntileakFatalError(String(subRes.value));
      if (subRes.kind === 'error') throw new AntileakFatalError('CNB subgroup enumeration failed.');
      for (const s of (subRes.value || [])) {
        if (s && typeof s === 'object' && s.path) queue.push(String(s.path));
      }
      const reposRes = await cnbPages(`/${safeGp}/-/repos`, cnbTok);
      if (reposRes.kind === 'fatal') throw new AntileakFatalError(String(reposRes.value));
      if (reposRes.kind === 'error') throw new AntileakFatalError('CNB repository enumeration failed.');
      if (reposRes.kind === 'resolved') {
        collectCnb(gp, reposRes.value);
      }
    }
    cnbGroups = [...seenPaths].sort();
    sources.push('cnb');
  }

  // Completeness checks (fail-closed without overwriting cache)
  if (!sources.length) {
    throw new AntileakFatalError('No private repository sources available (no seed, CNB token, gh CLI, or GH_TOKEN_n).');
  }
  const coveredFold = new Set([...covered].map(x => String(x).toLowerCase()));
  const missingOwners = expected.filter(o => !coveredFold.has(o.toLowerCase())).sort();
  if (missingOwners.length) {
    throw new AntileakFatalError(`Expected owners missing from all sources: ${missingOwners.join(', ')}`);
  }
  if (!expected.length && !priv.size) {
    throw new AntileakFatalError(
      'policy.expected_owners is empty and zero private repositories were found; refusing to write an empty fail-open cache.',
    );
  }

  const now = Date.now() / 1000;
  const cacheObj = {
    generated_at: now,
    expires_at: now + ttl,
    status: 'fresh',
    sources,
    covered_owners: [...covered].sort(),
    private: [...priv].sort(),
    owners: [...owners].sort(),
    patterns,
    token_owners: tokenOwners,
    cnb_groups: cnbGroups,
  };
  writePrivateJsonAtomicSync(effectiveCachePath, cacheObj);

  const summary = `private=${priv.size} owners=${owners.size} patterns=${patterns.length} sources=${sources.join('+')} ttl=${ttl}s`;
  return {
    ok: true,
    privateCount: priv.size,
    ownerCount: owners.size,
    patternCount: patterns.length,
    sources,
    ttl,
    summary,
  };
}

export async function resolvePrivateReposNode(
  names,
  {
    policyPath,
    cachePath = null,
    seedPath = null,
    negCachePath = null,
    env = process.env,
    timeoutMs = 8000,
    retryDelayMs = 500,
    signal = null,
    requestJson = null,
    lookupFn = null,
    runGh = null,
  } = {},
) {
  let policy = {};
  try {
    if (policyPath && fs.existsSync(policyPath)) {
      policy = readJsonNoFollowSync(policyPath, MAX_POLICY_BYTES);
    }
  } catch {
    policy = {};
  }

  const effectiveCachePath = cachePath || env.LOOMWARD_ANTILEAK_CACHE || policy.private_cache || '';
  const effectiveSeedPath = seedPath || env.LOOMWARD_ANTILEAK_SEED || policy.private_seed || '';
  const effectiveNegPath = negCachePath ?? (env.LOOMWARD_ANTILEAK_NEG_CACHE || policy.neg_cache || '');
  const rawCnbApi = String(env.CNB_API || policy.cnb_api || '').trim();
  const cnbApiBase = normalizeCnbApiOrigin(rawCnbApi);

  let cache = {};
  try {
    if (effectiveCachePath && fs.existsSync(effectiveCachePath)) {
      cache = readJsonNoFollowSync(effectiveCachePath, MAX_SEED_BYTES);
    }
  } catch { cache = {}; }
  let seed = {};
  try {
    if (effectiveSeedPath && fs.existsSync(effectiveSeedPath)) {
      seed = readJsonNoFollowSync(effectiveSeedPath, MAX_SEED_BYTES);
    }
  } catch { seed = {}; }

  const owners = [...new Set([
    ...(Array.isArray(cache.owners) ? cache.owners : []),
    ...(Array.isArray(cache.covered_owners) ? cache.covered_owners : []),
    ...(Array.isArray(seed.owners) ? seed.owners : []),
  ].map(x => String(x).trim()).filter(Boolean))].sort();
  const tokenOwners = cache.token_owners && typeof cache.token_owners === 'object' ? cache.token_owners : {};
  const srcs = Array.isArray(cache.sources) ? cache.sources : [];
  const useGh = srcs.includes('gh');
  const useTokens = srcs.some(s => String(s).startsWith('token') || s === 'token');
  const useGithub = useGh || useTokens;
  const useCnb = srcs.includes('cnb');

  const toks = new Map(useTokens ? collectGithubTokens(env) : []);
  const ctok = useCnb ? (() => {
    try { return readCnbToken(String(policy.cnb_token_file || '').trim(), env); } catch { return null; }
  })() : null;

  let neg = {};
  try {
    if (effectiveNegPath && fs.existsSync(effectiveNegPath)) {
      neg = readJsonNoFollowSync(effectiveNegPath, MAX_SEED_BYTES);
    }
  } catch { neg = {}; }

  const callJson = requestJson ?? ((url, opts) => fetchTrustedJson(url, {
    ...opts,
    timeoutMs,
    signal,
    env,
    lookupFn,
  }));
  const runGhFn = runGh ?? ((args, o) => defaultRunGh(args, { timeoutMs, signal, env, ...o }));

  async function githubRepoApi(owner, repo, tok) {
    if (!owner || owner === '.' || owner === '..' || !repo || repo === '.' || repo === '..') return 'skip';
    for (let attempt = 0; attempt < 2; attempt++) {
      try {
        const resp = await callJson(
          `https://api.github.com/repos/${safeSeg(owner)}/${safeSeg(repo)}`,
          {
            headers: { Authorization: `Bearer ${tok}`, Accept: 'application/vnd.github+json', 'User-Agent': 'loomward-resolve-private' },
            allowedHosts: TRUSTED_GITHUB_HOSTS,
          },
        );
        if (resp.statusCode === 403 || resp.statusCode === 404) {
          if (resp.statusCode === 403 && String(resp.headers?.['x-ratelimit-remaining'] || '') === '0') {
            return 'error';
          }
          return 'skip';
        }
        if (resp.statusCode >= 400) {
          if (attempt === 0) { await delay(retryDelayMs); continue; }
          return 'error';
        }
        return resp.data && typeof resp.data === 'object' && resp.data.private ? 'private' : 'public';
      } catch (error) {
        if (error?.fatal === true || error instanceof AntileakTlsPolicyError || error instanceof AntileakFatalError) {
          return 'error';
        }
        if (attempt === 0) { await delay(retryDelayMs); continue; }
        return 'error';
      }
    }
    return 'error';
  }

  async function cnbRepoApi(groupPath, repo, tok) {
    const segs = String(groupPath).split('/').filter(Boolean);
    if (!repo || repo === '.' || repo === '..' || !segs.length || segs.some(s => s === '.' || s === '..')) return 'skip';
    for (let attempt = 0; attempt < 2; attempt++) {
      try {
        const resp = await callJson(
          `${cnbApiBase}/${safeGroupPath(groupPath)}/${safeSeg(repo)}`,
          {
            headers: { Authorization: `Bearer ${tok}`, accept: 'application/json', 'User-Agent': 'loomward-resolve-private' },
            allowedHosts: TRUSTED_CNB_HOSTS,
          },
        );
        if (resp.statusCode === 403 || resp.statusCode === 404) return 'skip';
        if (resp.statusCode >= 400) {
          if (attempt === 0) { await delay(retryDelayMs); continue; }
          return 'error';
        }
        const d = resp.data;
        if (!d || typeof d !== 'object' || (!('visibility_level' in d) && !('visibility' in d))) {
          return 'skip';
        }
        const vis = String(d.visibility_level || d.visibility || '');
        return vis.toLowerCase() === 'public' ? 'public' : 'private';
      } catch (error) {
        if (error?.fatal === true || error instanceof AntileakTlsPolicyError || error instanceof AntileakFatalError) {
          return 'error';
        }
        if (attempt === 0) { await delay(retryDelayMs); continue; }
        return 'error';
      }
    }
    return 'error';
  }

  const runGhRepoFn = runGh
    ? async (args, o) => {
        try {
          const out = await runGh(args, o);
          return typeof out === 'string' ? { ok: true, stdout: out } : { ok: false, status: 'error' };
        } catch (error) {
          const text = `${error?.stdout || ''}\n${error?.stderr || ''}\n${error?.message || ''}`;
          const is404 = error?.statusCode === 404 || /\bHTTP\s+404\b|"status":\s*"?404\b|404\s+Not\s+Found/i.test(text);
          const is403NonRateLimit = (error?.statusCode === 403 || /\bHTTP\s+403\b/i.test(text)) && !/rate[\s_-]?limit/i.test(text);
          return { ok: false, status: (is404 || is403NonRateLimit) ? 'absent' : 'error' };
        }
      }
    : async (args, o) => {
        try {
          const { stdout } = await execFileAsync('gh', ['api', ...args], {
            shell: false,
            windowsHide: true,
            timeout: o?.timeoutMs ?? timeoutMs,
            maxBuffer: MAX_HTTP_BODY_BYTES,
            encoding: 'utf8',
            signal: o?.signal ?? signal,
            env,
          });
          return { ok: true, stdout };
        } catch (error) {
          const text = `${error?.stdout || ''}\n${error?.stderr || ''}\n${error?.message || ''}`;
          const is404 = /\bHTTP\s+404\b|"status":\s*"?404\b|404\s+Not\s+Found/i.test(text);
          const is403NonRateLimit = /\bHTTP\s+403\b/i.test(text) && !/rate[\s_-]?limit/i.test(text);
          return { ok: false, status: (is404 || is403NonRateLimit) ? 'absent' : 'error' };
        }
      };

  async function ghRepoApi(owner, repo) {
    if (!owner || owner === '.' || owner === '..' || !repo || repo === '.' || repo === '..') return 'skip';
    const res = await runGhRepoFn(['repos/' + safeSeg(owner) + '/' + safeSeg(repo), '--jq', '.private'], { timeoutMs });
    if (res.ok && typeof res.stdout === 'string') {
      const trimmed = res.stdout.trim();
      if (trimmed === 'true') return 'private';
      if (trimmed === 'false') return 'public';
    }
    if (!res.ok && res.status === 'absent') return 'skip';
    return 'error';
  }

  function mergeResults(results) {
    for (const want of ['private', 'error', 'public']) {
      const hit = results.find(r => r.status === want);
      if (hit) return hit;
    }
    return { status: 'absent', owner: '' };
  }

  const now = Date.now() / 1000;
  const out = {};
  for (const name of (names || []).filter(Boolean)) {
    const key = name.toLowerCase();
    const cachedEntry = neg[key];
    if (cachedEntry && typeof cachedEntry === 'object' && now - Number(cachedEntry.ts || 0) < NEG_TTL_SEC) {
      out[name] = { status: cachedEntry.status, owner: cachedEntry.owner || '', cached: true };
      continue;
    }

    const results = [];
    if (useGithub) {
      if (!owners.length || (!useGh && toks.size === 0)) {
        results.push({ status: 'error', owner: '' });
      } else {
        const slash = name.indexOf('/');
        const targetOwners = slash >= 0
          ? owners.filter(o => o.toLowerCase() === name.slice(0, slash).toLowerCase())
          : owners;
        const repoName = slash >= 0 ? name.slice(slash + 1) : name;
        let resolvedGh = null;
        let anyError = false;
        let anyPublic = null;
        for (const o of targetOwners) {
          let r = 'skip';
          if (useTokens && toks.size > 0) {
            const preferredToks = [];
            for (const [k, v] of toks.entries()) {
              if ((tokenOwners[k] || []).some(to => String(to).toLowerCase() === o.toLowerCase())) {
                preferredToks.push(v);
              }
            }
            const tryToks = preferredToks.length ? preferredToks : [...toks.values()];
            for (const tokVal of tryToks) {
              const apiR = await githubRepoApi(o, repoName, tokVal);
              if (apiR === 'private' || apiR === 'public') {
                r = apiR;
                break;
              }
              if (apiR === 'error') r = 'error';
            }
          }
          if (r !== 'private' && r !== 'public' && useGh) {
            const ghR = await ghRepoApi(o, repoName);
            if (ghR === 'private' || ghR === 'public') {
              r = ghR;
            } else if (ghR === 'error') {
              r = 'error';
            }
          }
          if (r === 'private') {
            resolvedGh = { status: 'private', owner: o };
            break;
          }
          if (r === 'public') anyPublic = o;
          else if (r === 'error') anyError = true;
        }
        results.push(
          resolvedGh || (anyError ? { status: 'error', owner: '' } : (anyPublic ? { status: 'public', owner: anyPublic } : { status: 'absent', owner: '' })),
        );
      }
    }

    if (useCnb) {
      const cnbGroupList = Array.isArray(cache.cnb_groups) ? cache.cnb_groups : [];
      if (!cnbApiBase || !ctok || !cnbGroupList.length) {
        results.push({ status: 'error', owner: '' });
      } else {
        const lastSlash = name.lastIndexOf('/');
        const targetGroups = lastSlash >= 0
          ? cnbGroupList.filter(g => {
              const oCf = name.slice(0, lastSlash).toLowerCase();
              const gStr = String(g);
              return gStr.toLowerCase() === oCf || gStr.split('/').pop().toLowerCase() === oCf;
            })
          : cnbGroupList;
        const repoName = lastSlash >= 0 ? name.slice(lastSlash + 1) : name;
        let resolvedCnb = null;
        let anyError = false;
        let anyPublic = null;
        for (const gp of targetGroups) {
          const r = await cnbRepoApi(gp, repoName, ctok);
          if (r === 'private') {
            resolvedCnb = { status: 'private', owner: gp };
            break;
          }
          if (r === 'public') anyPublic = gp;
          else if (r === 'error') anyError = true;
        }
        results.push(
          resolvedCnb || (anyError ? { status: 'error', owner: '' } : (anyPublic ? { status: 'public', owner: anyPublic } : { status: 'absent', owner: '' })),
        );
      }
    }

    if (!results.length) {
      out[name] = { status: 'error', owner: '', note: 'no usable source (refresh recorded none)' };
      continue;
    }
    const merged = mergeResults(results);
    out[name] = merged;
    if (merged.status !== 'error') {
      neg[key] = { status: merged.status, owner: merged.owner || '', ts: now };
    }
  }

  if (effectiveNegPath) {
    try {
      const pruned = {};
      for (const [k, v] of Object.entries(neg)) {
        if (v && typeof v === 'object' && now - Number(v.ts || 0) < NEG_TTL_SEC) {
          pruned[k] = v;
        }
      }
      writePrivateJsonAtomicSync(effectiveNegPath, pruned);
    } catch {}
  }

  return out;
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(import.meta.filename)) {
  const [cmd, ...rest] = process.argv.slice(2);
  if (cmd === 'refresh') {
    const res = await refreshPrivateCacheNode({ policyPath: process.env.LOOMWARD_ANTILEAK_POLICY });
    console.log(res.summary);
  } else if (cmd === 'resolve') {
    const out = await resolvePrivateReposNode(rest, { policyPath: process.env.LOOMWARD_ANTILEAK_POLICY });
    console.log(JSON.stringify(out));
  } else {
    console.error('Usage: node local/antileak-network.mjs <refresh|resolve [names...]>');
    process.exit(1);
  }
}
