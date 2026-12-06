// SPDX-License-Identifier: AGPL-3.0-only
// This file is part of LoomWard (织盾) and is licensed under GNU AGPLv3 with Additional Terms (see LICENSE and LICENSE-ADDITIONAL_TERMS-zh-CN.md; ref: LICENSE-ADDITIONAL_TERMS-en.md).
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { officialToolScopes, validateConsolePanelDecl } from '@loomward/shared';
import {
  VALID_TOPIC_ID_RE,
  createDecisionsServiceClient,
  isValidTopicId,
} from './service-manager.mjs';

export { contract } from './contract.mjs';
export {
  VALID_TOPIC_ID_RE,
  createDecisionsServiceClient,
  isValidTopicId,
} from './service-manager.mjs';

const SERVICE_DIR = path.resolve(import.meta.dirname, '..', 'service');

function isRegularFileSync(filePath) {
  try {
    return fs.statSync(filePath).isFile();
  } catch {
    return false;
  }
}

export function hasStandaloneDashboardHtml(webDir = null) {
  if (typeof webDir === 'string' && webDir.trim()) {
    return isRegularFileSync(path.join(path.resolve(webDir.trim()), 'dashboard.html'));
  }
  return (
    isRegularFileSync(path.join(SERVICE_DIR, 'core', 'web', 'dashboard.html'))
    || isRegularFileSync(path.join(SERVICE_DIR, 'web', 'dashboard.html'))
  );
}

export const name = 'plugin-decisions';

export const DECISIONS_TOOLS = Object.freeze([
  Object.freeze({
    name: 'mcp__decisions__export_context',
    description: '[Decisions Ledger] Export structured human-agent governance decisions and constraints context (read-only).',
    scopes: officialToolScopes('mcp__decisions__export_context'),
    inputSchema: {
      type: 'object',
      properties: {
        module: { type: 'string', description: 'Optional module filter.' },
        topic_id: { type: 'string', description: 'Optional specific topic ID.' },
        path: { type: 'string', description: 'Optional file path keyword filter.' },
      },
      required: [],
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  }),
  Object.freeze({
    name: 'mcp__decisions__check_consistency',
    description: '[Decisions Ledger] Verify SQLite index, Markdown files, and metadata.json consistency (read-only).',
    scopes: officialToolScopes('mcp__decisions__check_consistency'),
    inputSchema: { type: 'object', properties: {}, required: [] },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  }),
  Object.freeze({
    name: 'mcp__decisions__record',
    description: '[Decisions Ledger] Create or update a decision topic with CAS expected_version optimistic locking and request_id idempotency (requires exact local human approval).',
    scopes: officialToolScopes('mcp__decisions__record'),
    inputSchema: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['create', 'save'], description: 'Create a new topic or update an existing topic with CAS expected_version.' },
        topic_id: { type: 'string', description: 'Topic identifier (required for save, optional for create).' },
        expected_version: { type: 'integer', description: 'Expected topic version for CAS optimistic locking on save.' },
        request_id: { type: 'string', description: 'Stable idempotency request_id for safe retries.' },
        payload: {
          type: 'object',
          description: 'Topic data fields: title, workflow_state (discussing|pending|decided|deferred|superseded), decision_outcome (""|accepted|partially_accepted|rejected), implementation_state (not_started|in_progress|implemented|verified), new_user_opinion, new_agent_reply.',
        },
      },
      required: ['action', 'payload'],
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  }),
]);

const TOOL_MAP = new Map(DECISIONS_TOOLS.map(tool => [tool.name, tool]));
const SAFE_CLIENT_ERROR_RE =
  /^(?:Invalid topic_id|Invalid payload\.id|Valid topic_id|Unsupported decisions record action|Decisions record payload|Decisions (?:status|topics|context|consistency) HTTP \d{3}$|Decisions service request (?:cancelled|timed out))/;

export function createDecisionsAdapterDescriptor() {
  return Object.freeze({
    id: 'decisions',
    boundary: 'out-of-process',
    axes: ['workflow_state', 'decision_outcome', 'implementation_state'],
    tools: DECISIONS_TOOLS.map(t => t.name),
    archiveBranch: 'archive/agent-decisions-dashboard',
  });
}

export function createDecisionsToolProvider({ client } = {}) {
  const target = client?.getBaseUrl?.() || 'managed-loopback';
  function getApprovalContext(toolName) {
    const toolDef = TOOL_MAP.get(toolName);
    if (!toolDef) return null;
    const scopes = [...(toolDef.scopes || [])];
    const policyDigest = crypto.createHash('sha256').update(JSON.stringify({
      serverId: 'decisions',
      target,
      tool: toolName,
      scopes,
    })).digest('hex');
    return Object.freeze({
      mode: 'mcp',
      serverId: 'decisions',
      target,
      tool: toolName,
      policyDigest,
    });
  }
  return Object.freeze({
    id: 'decisions',
    executionBoundary: 'out-of-process',
    getApprovalContext,
    ownsTool(toolName) {
      return TOOL_MAP.has(toolName);
    },
    getToolScopes() {
      const map = new Map();
      for (const tool of DECISIONS_TOOLS) {
        map.set(tool.name, [...tool.scopes]);
      }
      return map;
    },
    checkToolEnabled(toolName) {
      if (!TOOL_MAP.has(toolName)) {
        return { enabled: false, capability: 'decisions', reason: 'Unknown decisions ledger tool.' };
      }
      if (!client || client.isClosed()) {
        return { enabled: false, capability: 'decisions', reason: 'Decisions ledger service is unavailable.' };
      }
      return { enabled: true, capability: 'decisions' };
    },
    async listTools() {
      if (!client || client.isClosed()) return [];
      return DECISIONS_TOOLS.map(({ scopes: _scopes, ...def }) => structuredClone(def));
    },
    async callTool(toolName, args = {}, { signal } = {}) {
      if (!client || client.isClosed()) {
        return { content: [{ type: 'text', text: 'Decisions ledger service is closed.' }], isError: true };
      }
      try {
        if (toolName === 'mcp__decisions__export_context') {
          const data = await client.exportContext({
            module: args.module,
            topicId: args.topic_id,
            pathKeyword: args.path,
          }, { signal });
          return { content: [{ type: 'text', text: JSON.stringify(data) }], structuredContent: data };
        }
        if (toolName === 'mcp__decisions__check_consistency') {
          const data = await client.checkConsistency({ signal });
          return { content: [{ type: 'text', text: JSON.stringify(data) }], structuredContent: data };
        }
        if (toolName === 'mcp__decisions__record') {
          const res = await client.recordDecision({
            action: args.action || 'create',
            topicId: args.topic_id,
            expectedVersion: args.expected_version,
            requestId: args.request_id,
            payload: args.payload,
          }, { signal });
          const isError = res.status < 200 || res.status >= 300;
          // Server-side 5xx messages may embed host paths or stack details; never relay them to remote callers.
          const safeData = res.status >= 500
            ? { error: typeof res.data?.error === 'string' ? res.data.error.slice(0, 64) : 'server_error' }
            : (res.data && typeof res.data === 'object' ? res.data : {});
          return {
            content: [{ type: 'text', text: JSON.stringify(Object.keys(safeData).length ? safeData : { status: res.status }) }],
            structuredContent: { httpStatus: res.status, ...safeData },
            ...(isError ? { isError: true } : {}),
          };
        }
        return { content: [{ type: 'text', text: `Unknown tool: ${toolName}` }], isError: true };
      } catch (err) {
        if (signal?.aborted) throw err;
        const raw = typeof err?.message === 'string' ? err.message : '';
        const safe = SAFE_CLIENT_ERROR_RE.test(raw) ? raw : 'Decisions ledger invocation failed.';
        return { content: [{ type: 'text', text: safe }], isError: true };
      }
    },
    health() {
      return { status: client && !client.isClosed() ? 'ready' : 'closed', executionBoundary: 'out-of-process' };
    },
    close: () => (client ? client.close() : Promise.resolve()),
  });
}

export async function apply(ctx, config = {}) {
  const client = config.client ?? createDecisionsServiceClient({
    baseUrl: config.baseUrl,
    pythonPath: config.pythonPath,
    configPath: config.configPath,
    host: config.host,
    port: config.port,
    spawnService: config.spawnService === true,
    timeoutMs: config.timeoutMs,
    serviceToken: config.serviceToken,
  });

  if (config.eagerStart === true) {
    await client.ensureRunning();
  }

  const provider = createDecisionsToolProvider({ client });
  const providerSlot = ctx.get('tool:provider@1');
  if (providerSlot) {
    providerSlot.register('decisions', provider);
  }

  const panelSlot = ctx.get('console:panel@1');
  if (panelSlot) {
    panelSlot.register('decisions', validateConsolePanelDecl({
      id: 'decisions',
      title: '人机决策台账',
      subtitle: '独立 Python + SQLite 回环台账（三轴状态治理 · CAS 乐观锁 · 幂等回执）',
      category: 'integrations',
      order: 25,
      executionBoundary: 'out-of-process',
      async getSnapshot(context = {}) {
        // Read-only panel polls must never spawn a background subprocess as a side-effect.
        const url = client.getBaseUrl();
        if (!url || client.isClosed()) {
          return {
            status: 'idle',
            summary: [{ label: '服务状态', value: '待按需启动', tone: 'neutral' }],
            notices: [{ tone: 'info', text: '首次调用决策工具或启用 eagerStart 后自动同步只读台账状态。' }],
          };
        }
        try {
          const summary = await client.getSummary({ timeoutMs: 1500, signal: context?.signal });
          const checked = summary.last_consistency;
          const current = checked?.revision === summary.revision;
          const consistent = current && checked.consistent === true;
          const checkLabel = !checked ? '尚未核查' : !current ? '台账已更新，待复核' : consistent ? '一致' : '发现差异';
          const standalone = Boolean(config.baseUrl && !config.spawnService && !config.serviceToken && hasStandaloneDashboardHtml(config.webDir));
          return {
            status: consistent ? 'ok' : 'warn',
            summary: [
              { label: '上次一致性核查', value: checkLabel, tone: consistent ? 'ok' : 'warn' },
              { label: '决策议题', value: String(summary.total), tone: 'info' },
              { label: '隔离模式', value: 'out-of-process', tone: 'ok' },
            ],
            table: {
              columns: ['议题 ID', '标题', '流程状态', '版本'],
              rows: summary.topics.map(item => [
                String(item.id || ''),
                String(item.title || ''),
                String(item.workflow_state || item.lifecycle_status || item.lifecycle_state || item.status || ''),
                `v${item.version ?? 1}`,
              ]),
            },
            notices: [{
              tone: 'info',
              text: standalone
                ? '独立看板使用本机服务配置的访问权限。'
                : '台账详情通过本机审批工具读取，可使用一致性检查工具核验当前版本。',
            }],
            links: standalone
              ? [{ label: '打开独立决策台账', href: url }]
              : [],
          };
        } catch {
          return {
            status: 'idle',
            summary: [{ label: '服务状态', value: '未连接或待启动', tone: 'warn' }],
            notices: [{ tone: 'info', text: '配置 decisions 回环服务后即可自动同步只读台账状态。' }],
          };
        }
      },
    }));
  }

  ctx.effect(() => async () => {
    await client.close();
  }, 'decisions:close');
}
