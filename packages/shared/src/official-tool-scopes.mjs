// SPDX-License-Identifier: AGPL-3.0-only
export const CLOUDFORGE_TOOL_PREFIX = 'mcp__cloudforge__';
export const CLOUDFORGE_REMOTE_NAME_PATTERN = /^[A-Za-z0-9_.-]{1,64}$/;
// Strict read-only allowlist: any remote tool not matching an explicit read-only prefix defaults to 'write'.
const READ_ONLY_PREFIX_ALLOWLIST =
  /^(?:get|list|search|read|describe|inspect|show|view|check|status|diff|log|blame|stats|health)(?:$|[_.-])/i;
const WRITE_OVERRIDE_DENYLIST =
  /(?:^|[_.-])(create|update|delete|remove|merge|push|close|reopen|approve|reject|moderate|moderator|ban|unban|grant|revoke|trigger|dispatch|release|publish|edit|write|set|add|commit|review|comment|label|assign|archive|transfer|admin|fork|deploy|run|cancel|lock|unlock|revert|rotate|invite|patch|sync|import|purge|exec|execute|restart|start|stop|reset|destroy|wipe|clean|drop|fix|mutate|send|post|upload|build|install|enable|disable|kill|terminate|rename|move|restore|rollback|flush|clear|secret|secrets|credential|credentials|token|tokens)(?:$|[_.-])/i;

export function classifyCloudForgeToolRisk(remoteName) {
  const name = String(remoteName || '');
  if (WRITE_OVERRIDE_DENYLIST.test(name)) return 'write';
  if (READ_ONLY_PREFIX_ALLOWLIST.test(name)) return 'read';
  return 'write';
}

const read = Object.freeze(['computer:read']);
const write = Object.freeze(['computer:read', 'computer:write']);

export function officialToolScopes(name) {
  if (name === 'mcp__decisions__export_context' || name === 'mcp__decisions__check_consistency') return read;
  if (name === 'mcp__decisions__record') return write;
  if (typeof name !== 'string' || !name.startsWith(CLOUDFORGE_TOOL_PREFIX)) return null;
  const remoteName = name.slice(CLOUDFORGE_TOOL_PREFIX.length);
  if (!CLOUDFORGE_REMOTE_NAME_PATTERN.test(remoteName)) return null;
  return classifyCloudForgeToolRisk(remoteName) === 'read' ? read : write;
}
