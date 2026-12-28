// SPDX-License-Identifier: AGPL-3.0-only
// This file is part of AgentDock Bridge and is licensed under GNU AGPLv3 with Additional Terms (see LICENSE and LICENSE-ADDITIONAL_TERMS-zh-CN.md; ref: LICENSE-ADDITIONAL_TERMS-en.md).

// Anthropic / Claude access blocklist:
//   - ASN AS399358
//   - Official outbound/owned ranges: https://platform.claude.com/docs/en/api/ip-addresses
//   - Official crawler prefixes: https://claude.com/crawling/bots.json (2026-12-19)
//   - Official crawler / web-fetch User-Agents
export const ANTHROPIC_BLOCKED_ASN = 399358;
export const ANTHROPIC_BLOCKED_UA_RE = /claudebot|claude-searchbot|claude-user|claude-web|anthropic-ai/i;

export const ANTHROPIC_BLOCKED_CIDRS = Object.freeze([
  '160.79.104.0/21',
  '153.61.208.0/20',
  '153.61.224.0/22',
  '2607:6bc0::/48',
  '216.73.216.0/22',
  '34.152.124.140/32',
  '34.153.21.190/32',
  '34.162.27.34/32',
  '34.162.86.102/32',
  '34.162.90.102/32',
  '34.162.111.78/32',
  '34.162.153.71/32',
  '34.162.191.81/32',
  '34.162.230.222/32',
  '34.162.244.71/32',
  '34.186.252.4/32',
  '136.79.143.251/32',
  '136.83.20.215/32',
]);

export const ANTHROPIC_PRIVATE_ROBOTS_TXT = [
  'User-agent: ClaudeBot',
  'Disallow: /',
  '',
  'User-agent: Claude-SearchBot',
  'Disallow: /',
  '',
  'User-agent: Claude-User',
  'Disallow: /',
  '',
  'User-agent: Claude-Web',
  'Disallow: /',
  '',
  'User-agent: anthropic-ai',
  'Disallow: /',
  '',
  'User-agent: *',
  'Disallow: /',
  '',
].join('\n');

function parseIpv4(input) {
  const parts = input.split('.');
  if (parts.length !== 4) return null;
  const bytes = new Uint8Array(4);
  for (let i = 0; i < 4; i++) {
    if (!/^(0|[1-9]\d{0,2})$/.test(parts[i])) return null;
    const val = Number(parts[i]);
    if (val > 255) return null;
    bytes[i] = val;
  }
  return { version: 4, bytes };
}

function parseIpv6(input) {
  if (input.includes('%')) return null;
  let expanded = input;
  if (expanded.includes('.')) {
    const lastColon = expanded.lastIndexOf(':');
    if (lastColon < 0) return null;
    const embedded = parseIpv4(expanded.slice(lastColon + 1));
    if (!embedded) return null;
    const hi = (embedded.bytes[0] << 8) | embedded.bytes[1];
    const lo = (embedded.bytes[2] << 8) | embedded.bytes[3];
    expanded = `${expanded.slice(0, lastColon)}:${hi.toString(16)}:${lo.toString(16)}`;
  }
  const dbl = expanded.indexOf('::');
  if (dbl >= 0 && dbl !== expanded.lastIndexOf('::')) return null;
  let groups;
  if (dbl < 0) {
    groups = expanded.split(':');
    if (groups.length !== 8) return null;
  } else {
    const left = expanded.slice(0, dbl);
    const right = expanded.slice(dbl + 2);
    const leftParts = left ? left.split(':') : [];
    const rightParts = right ? right.split(':') : [];
    if (leftParts.length + rightParts.length >= 8) return null;
    groups = [...leftParts, ...Array(8 - leftParts.length - rightParts.length).fill('0'), ...rightParts];
  }
  if (groups.length !== 8 || groups.some(g => !/^[0-9a-fA-F]{1,4}$/.test(g))) return null;
  const bytes = new Uint8Array(16);
  for (let i = 0; i < 8; i++) {
    const val = Number.parseInt(groups[i], 16);
    bytes[i * 2] = val >>> 8;
    bytes[i * 2 + 1] = val & 0xff;
  }
  let isMapped = true;
  for (let i = 0; i < 10; i++) if (bytes[i] !== 0) { isMapped = false; break; }
  if (isMapped && bytes[10] === 0xff && bytes[11] === 0xff) {
    return { version: 4, bytes: bytes.slice(12) };
  }
  return { version: 6, bytes };
}

function parseIp(raw) {
  if (typeof raw !== 'string') return null;
  let value = raw.trim();
  if (!value || value.length > 64) return null;
  const bracketMatch = /^\[([0-9a-fA-F:.]{2,45})\](?::\d{1,5})?$/.exec(value);
  if (bracketMatch) {
    value = bracketMatch[1];
  } else {
    const ipv4PortMatch = /^(\d{1,3}(?:\.\d{1,3}){3})(?::\d{1,5})?$/.exec(value);
    if (ipv4PortMatch) value = ipv4PortMatch[1];
  }
  return value.includes(':') ? parseIpv6(value) : parseIpv4(value);
}

const PARSED_NETWORKS = Object.freeze(ANTHROPIC_BLOCKED_CIDRS.map(entry => {
  const [addrStr, prefixStr] = entry.split('/');
  const address = parseIp(addrStr);
  const prefixLength = Number(prefixStr);
  if (!address || !Number.isInteger(prefixLength)) {
    throw new Error(`Invalid Anthropic block CIDR: ${entry}`);
  }
  return Object.freeze({ address, prefixLength });
}));

function matchesNetwork(candidate, network) {
  if (candidate.version !== network.address.version) return false;
  const fullBytes = Math.floor(network.prefixLength / 8);
  const remBits = network.prefixLength % 8;
  for (let i = 0; i < fullBytes; i++) {
    if (candidate.bytes[i] !== network.address.bytes[i]) return false;
  }
  if (remBits > 0) {
    const mask = (0xff << (8 - remBits)) & 0xff;
    if ((candidate.bytes[fullBytes] & mask) !== (network.address.bytes[fullBytes] & mask)) return false;
  }
  return true;
}

export function isBlockedAnthropicRequest(request) {
  const rawAsn = request?.cf?.asn;
  if (rawAsn !== undefined && rawAsn !== null && rawAsn !== '') {
    const asn = Number(rawAsn);
    if (Number.isInteger(asn) && asn === ANTHROPIC_BLOCKED_ASN) return true;
  }
  const ua = request.headers.get('user-agent');
  if (ua && ANTHROPIC_BLOCKED_UA_RE.test(ua)) return true;
  const clientIp = parseIp(request.headers.get('cf-connecting-ip'));
  if (clientIp) {
    for (const net of PARSED_NETWORKS) {
      if (matchesNetwork(clientIp, net)) return true;
    }
  }
  return false;
}

export function anthropicBlockedResponse(request) {
  const body = request.method === 'HEAD' ? null : '403 Forbidden: Access by Anthropic/Claude is not permitted.\n';
  return new Response(body, {
    status: 403,
    headers: {
      'content-type': 'text/plain; charset=utf-8',
      'cache-control': 'no-store',
      'x-content-type-options': 'nosniff',
      'strict-transport-security': 'max-age=31536000',
    },
  });
}
