// SPDX-License-Identifier: AGPL-3.0-only
// This file is part of LoomWard (织盾) and is licensed under GNU AGPLv3 with Additional Terms (see LICENSE and LICENSE-ADDITIONAL_TERMS-zh-CN.md; ref: LICENSE-ADDITIONAL_TERMS-en.md).

export {
  MAX_RPC_BYTES,
  MAX_REPLY_BYTES,
  MAX_WS_PAYLOAD_BYTES,
  MAX_STREAM_CHUNKS,
  MAX_STREAM_FRAME_BYTES,
  MAX_STREAM_TOTAL_BYTES,
  STREAM_FRAME_TYPES,
  HEARTBEAT_INTERVAL_MS,
  HEARTBEAT_MAX_AGE_MS,
  FIRST_HEARTBEAT_GRACE_MS,
  REQUEST_MAX_TTL_MS,
  COMPUTER_SCOPES,
  OAUTH_SCOPES,
  PROTOCOL_VERSIONS,
  APPROVAL_EXEMPT_TOOLS,
  BUILTIN_TOOL_SCOPES,
} from '@loomward/shared';

export function assertValidBridgeOrigin(origin) {
  const url = new URL(origin);
  const isLoopback = ['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname);
  if (!['https:', 'http:'].includes(url.protocol) || (url.protocol === 'http:' && !isLoopback)) {
    throw new Error('The bridge requires HTTPS, except on loopback for tests.');
  }
  if (url.username || url.password || url.pathname !== '/' || url.search || url.hash) {
    throw new Error('Expected a canonical origin without a path or credentials.');
  }
  return url;
}

export function buildBridgeWebSocketUrl(origin) {
  const base = assertValidBridgeOrigin(origin);
  const wsUrl = new URL('/bridge', base);
  wsUrl.protocol = base.protocol === 'https:' ? 'wss:' : 'ws:';
  return wsUrl;
}
