// SPDX-License-Identifier: AGPL-3.0-only
// This file is part of AgentDock Bridge and is licensed under GNU AGPLv3 with Additional Terms (see LICENSE and LICENSE-ADDITIONAL_TERMS-zh-CN.md; ref: LICENSE-ADDITIONAL_TERMS-en.md).
// Use Wrangler's existing OAuth login locally. Never print its token or HTTP headers.
import fs from 'node:fs/promises';
import { constants } from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const MAX_WRANGLER_CONFIG_BYTES = 256 * 1024;

async function readLocalConfigFile(file) {
  const handle = await fs.open(file, constants.O_RDONLY | (constants.O_NOFOLLOW || 0));
  try {
    const stat = await handle.stat();
    if (!stat.isFile() || stat.size > MAX_WRANGLER_CONFIG_BYTES) throw new Error('Invalid config file.');
    return await handle.readFile('utf8');
  } finally {
    await handle.close().catch(() => {});
  }
}

async function resolveCloudflareToken() {
  if (process.env.CLOUDFLARE_API_TOKEN) return process.env.CLOUDFLARE_API_TOKEN.trim();
  const home = os.homedir();
  const candidates = process.platform === 'win32'
    ? [
        ...(process.env.APPDATA ? [path.join(process.env.APPDATA, 'xdg.config', '.wrangler', 'config', 'default.toml')] : []),
        path.join(home, '.wrangler', 'config', 'default.toml'),
      ]
    : [
        ...(process.env.XDG_CONFIG_HOME ? [path.join(process.env.XDG_CONFIG_HOME, '.wrangler', 'config', 'default.toml')] : []),
        ...(process.platform === 'darwin' ? [path.join(home, 'Library', 'Preferences', '.wrangler', 'config', 'default.toml')] : []),
        path.join(home, '.config', '.wrangler', 'config', 'default.toml'),
        path.join(home, '.wrangler', 'config', 'default.toml'),
      ];
  for (const file of candidates) {
    try {
      const text = await readLocalConfigFile(file);
      const token = text.match(/^oauth_token\s*=\s*"([^"]+)"/m)?.[1];
      if (token) return token;
    } catch {}
  }
  throw new Error('Wrangler OAuth login or CLOUDFLARE_API_TOKEN not found');
}

export async function configuredWorkerName(configFile = path.resolve(import.meta.dirname, '../wrangler.jsonc')) {
  const { unstable_readConfig } = await import('wrangler');
  const { name } = unstable_readConfig({ config: configFile }, { hideWarnings: true });
  if (typeof name !== 'string' || !/^[a-z0-9][a-z0-9-]*$/.test(name)) {
    throw new Error('Set the deployed Worker name in the private Wrangler configuration.');
  }
  return name;
}

export async function cloudflare(pathname, options = {}) {
  if (typeof pathname !== 'string' || !pathname.startsWith('/') || pathname.startsWith('//')) {
    throw new Error('Cloudflare API resource path must begin with a single "/".');
  }
  const targetUrl = new URL(`/client/v4${pathname}`, 'https://api.cloudflare.com');
  if (targetUrl.origin !== 'https://api.cloudflare.com' || !targetUrl.pathname.startsWith('/client/v4/')) {
    throw new Error('Cloudflare API resource path escaped /client/v4/.');
  }
  const token = await resolveCloudflareToken();
  const mergedHeaders = new Headers(options.headers || {});
  if (!mergedHeaders.has('content-type')) mergedHeaders.set('content-type', 'application/json');
  mergedHeaders.set('authorization', `Bearer ${token}`);
  const response = await fetch(targetUrl, {
    ...options,
    headers: mergedHeaders,
    redirect: 'error',
    signal: options.signal ?? AbortSignal.timeout(30000),
  });
  const data = await response.json();
  if (!response.ok || !data.success) throw new Error(`Cloudflare ${response.status}: ${JSON.stringify(data.errors)}`);
  return data.result;
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(import.meta.filename)) {
  const resource = process.argv[2];
  if (!resource?.startsWith('/')) throw new Error('Pass a Cloudflare API resource path');
  console.log(JSON.stringify(await cloudflare(resource), null, 2));
}
