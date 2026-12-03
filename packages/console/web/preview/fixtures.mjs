// SPDX-License-Identifier: AGPL-3.0-only
// Original, synthetic examples. Never load a host snapshot or user state here.
export const EXAMPLE_REQUEST_ID = 'example-read-file';
const exampleTime = '2026-12-01T08:00:00.000Z';
const exampleArgs = { path: '/workspace/example/README.txt', max_bytes: 4096 };

const tool = (name, title, group, kind, parameters, args) => ({
  name, title, group, kind, parameters, enabled: false,
  description: '公开示例契约；此站未连接设备，不执行工具调用。',
  disabledReason: '公开只读演示：所有工具执行均不可用。',
  scopes: group === 'fileRead' || group === 'context' ? ['computer:read'] : group === 'exec' ? ['computer:execute'] : ['computer:write'],
  requiresApproval: name !== 'computer_context',
  annotations: { readOnlyHint: group === 'fileRead' || group === 'context', destructiveHint: group === 'fileWrite' || group === 'exec' },
  canDo: ['查看 LoomWard 真实控制台中的工具契约与示例参数。'],
  limits: ['示例只存在于浏览器内存中。', '执行、批准、写入与出站连接均未开放。'],
  sampleCall: { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } },
  stats: { totalCalls: 0, successCount: 0, blockedCount: 0, pendingApprovalCount: 0 },
});
const param = (name, description, required = true, type = 'string') =>
  ({ name, description, required, type, enumValues: null, minimum: null, maximum: null });

export function createFixtures() {
  const tools = [
    tool('computer_context', '环境上下文 · 示例', 'context', 'CONTEXT', [], {}),
    tool('read_file', '读取文件 · 示例', 'fileRead', 'READ', [
      param('path', '已批准工作区内的文件路径。'),
      param('max_bytes', '最多返回的 UTF-8 字节数。', false, 'integer'),
    ], exampleArgs),
    tool('write_file', '写入文件 · 示例', 'fileWrite', 'WRITE', [
      param('path', '已批准工作区内的文件路径。'),
      param('content', '写入的 UTF-8 文本。'),
    ], { path: '/workspace/example/note.txt', content: '公开示例，不会写入。' }),
    tool('exec_command', '容器命令 · 示例', 'exec', 'EXEC', [
      param('cmd', '仅在已批准的隔离运行器中执行的命令。'),
      param('cwd', '已批准的工作目录。', false),
    ], { cmd: 'pwd', cwd: '/workspace/example' }),
  ];
  const cache = { status: 'missing', updatedAt: null, expiresInSeconds: 0, privateCount: 0, patternCount: 0, ownerCount: 0, sources: [] };
  const mcpServers = { serverCount: 0, enabledServerCount: 0, totalToolCount: 0, enabledToolCount: 0, items: [] };
  const request = {
    id: EXAMPLE_REQUEST_ID, idShort: 'example', tool: 'read_file', executionMode: 'docker',
    clientId: '公开示例（未连接）', approvable: true, alreadyApproved: false,
    createdAt: exampleTime, expiresAt: '2099-01-01T00:00:00.000Z',
  };
  const events = [
    { key: 'example-guard', time: exampleTime, name: 'read_file · 示例', source: 'preview', label: '示例：等待本机审批', tone: 'warn',
      detail: '仅演示审批边界，没有读取任何文件。', meta: { reason: 'EXAMPLE_ONLY', network: 'none' } },
    { key: 'example-exec', time: exampleTime, name: 'exec_command · 示例', source: 'preview', label: '示例：执行关闭', tone: 'err',
      detail: '仅演示能力关闭状态，没有启动命令或容器。', meta: { reason: 'PUBLIC_PREVIEW_READ_ONLY', network: 'none' } },
  ];
  const snapshot = {
    publicPreview: true, exampleData: true, observedAt: exampleTime, executionMode: 'docker',
    originRole: 'unified', connected: false,
    daemon: { online: false, supervisorAlive: false, connectorAlive: false, gatewayReachable: false, gatewayUrl: null },
    sandbox: { configAllowExec: false, available: false, runningCount: 0 },
    capabilities: { fileRead: false, fileWrite: false, allowExec: false, mountMode: 'locked', effectiveTools: tools, tools: {} },
    approvals: { pendingCount: 1, items: [request] },
    kernel: { connected: false, roots: [], units: [], pendingTrustDecisions: [] },
    antileak: { mounted: false, status: 'missing', cache },
    security: { requirePasskey: false, passkeyRequired: false, requireLocalApproval: true },
    mcpServers, events, channelEvents: [], telemetry: { totalAuditSuccess: 0, totalAuditFailed: 0, totalBlocked: 0 },
    panels: [{
      id: 'public-example', title: '声明式扩展面板 · 示例', subtitle: '使用真实 console:panel@1 渲染器展示合成 JSON；没有连接插件。',
      category: '公开示例', status: 'offline',
      summary: [{ label: '已连接设备', value: '0' }, { label: '可执行操作', value: '0' }, { label: '数据来源', value: '内置示例' }],
      notices: [{ tone: 'info', text: '此面板只解释展示契约，不代表任何真实服务正在运行。' }],
      tables: [{ title: '展示能力', columns: ['内容', '演示边界'], rows: [
        ['统计与状态', '仅合成数据'], ['表格与说明', '原生安全 DOM 渲染'], ['设备 / MCP / 凭据', '未连接、未收集'],
      ] }],
      links: [{ label: '阅读扩展契约', href: 'https://docs.cbnv.me/loomward/docs/contracts' }],
    }],
  };
  const fencing = {
    publicPreview: true, exampleData: true, exists: false, cache,
    config: { forbiddenPatterns: ['PUBLIC_PREVIEW_EXAMPLE_ONLY'], secretRegexes: [],
      agentBranchPrefixes: ['example/'], expectedOwners: [], agentProviderEmails: [],
      agentSigningFingerprint: '', signingInstructions: '', exemptTools: [],
      privateCacheTtl: 28800, resolveBudget: 30, resignExempt: false, cnbApi: 'https://api.cnb.cool' },
    rules: [
      ['R1', '私有仓边界', '调用前', '校验仓库归属；演示站不查询仓库。'],
      ['R2', '敏感模式', '调用前', '按本地策略匹配敏感内容。'],
      ['R3', '提交署名', '提交前', '检查提交与协作署名约定。'],
      ['R4', '私有仓缓存', '调用前', '依据离线缓存核对边界。'],
      ['R5', '分支约束', '提交前', '检查已配置的分支规则。'],
      ['R6', '签名身份', '提交前', '核对配置中的签名身份。'],
      ['R7', '凭据模式', '调用前', '拒绝可能泄漏的凭据内容。'],
    ].map(([id, name, stage, summary]) => ({ id, name, stage, summary })),
  };
  return {
    reads: {
      '/api/auth/state': { authenticated: true, initialized: true, previewMode: true, publicPreview: true, authMethod: 'public-example', sessionPersistence: 'none' },
      '/api/status': snapshot,
      '/api/plugin-secrets/meta': { publicPreview: true, units: [] },
      '/api/fencing/config': fencing,
      '/api/mcp-servers': { publicPreview: true, ...mcpServers },
    },
    review: { publicPreview: true, id: EXAMPLE_REQUEST_ID, executionMode: 'docker',
      digest: 'EXAMPLE_ONLY_NOT_AN_AUTHORIZATION',
      requestText: JSON.stringify({ exampleData: true, connected: false, method: 'tools/call', params: { name: 'read_file', arguments: exampleArgs } }, null, 2) },
  };
}
