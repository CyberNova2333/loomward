// SPDX-License-Identifier: AGPL-3.0-only
// This file is part of LoomWard (织盾) and is licensed under GNU AGPLv3 with Additional Terms (see LICENSE and LICENSE-ADDITIONAL_TERMS-zh-CN.md; ref: LICENSE-ADDITIONAL_TERMS-en.md).
import { OUTBOUND_TLS_OPTIONS } from '../packages/shared/src/network-policy.mjs';
import http from 'node:http';
import https from 'node:https';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { buildNativeTools } from './native-runtime.mjs';
import { buildSandboxTools } from './sandbox.mjs';
import {
  APPROVAL_EXEMPT_TOOLS,
  getToolScopes,
  isValidExternalToolName,
} from './request-policy.mjs';
import { REQUEST_FILE, MAX_RECORD_BYTES, validRequest } from './approval-store.mjs';
import { safeText } from './approval-cli.mjs';
import {
  assertConfigOutsideWorkspace,
  loadWorkspaceRootsFromStateConfig,
  readCapabilitiesSync,
  TOOL_CAPABILITY_GROUPS,
  isToolEnabled,
} from './capabilities.mjs';
import { publicMcpRegistrySnapshot } from './mcp-registry.mjs';
import {
  assertPrivateFile,
  assertTrustedBinary,
  findOwnedProcess,
  sanitizedToolEnv,
} from './host-safety.mjs';
import { SECRET_META_FILE } from './host-secrets.mjs';
import {
  detectHostPasskeySupport,
  readWebUiAuthSync,
  publicWebUiAuthSummary,
} from './webui-auth.mjs';

const execFileAsync = promisify(execFile);

export function isLoopbackHost(host) {
  return host === '127.0.0.1' || host === '::1' || host === 'localhost';
}

const MAX_TRUSTED_JSON_BYTES = 2 * 1024 * 1024;

function readTrustedJsonFile(filePath, requirePrivateState = true) {
  if (requirePrivateState) {
    assertPrivateFile(filePath);
  }
  const fd = fs.openSync(filePath, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile() || stat.nlink !== 1) {
      throw new Error('Configuration file must be a regular single-link file.');
    }
    if (stat.size > MAX_TRUSTED_JSON_BYTES) {
      throw new Error('Configuration file exceeds maximum allowed size.');
    }
    if (requirePrivateState && process.platform !== 'win32') {
      if (typeof process.getuid === 'function' && stat.uid !== process.getuid()) {
        throw new Error('Private file has an untrusted owner.');
      }
      if ((stat.mode & 0o077) !== 0) {
        throw new Error('Private file permissions must restrict access to the owner (0600).');
      }
    }
    return JSON.parse(fs.readFileSync(fd, 'utf8'));
  } finally {
    fs.closeSync(fd);
  }
}

function isProcessAliveCrossPlatform(recordFile, expectedSource) {
  if (process.platform !== 'win32') return findOwnedProcess(recordFile, expectedSource);
  try {
    const record = JSON.parse(fs.readFileSync(recordFile, 'utf8'));
    if (!Number.isSafeInteger(record?.pid) || record.pid <= 0) return null;
    process.kill(record.pid, 0);
    return { pid: record.pid };
  } catch {
    return null;
  }
}

function readTailLines(filePath, maxLines = 40, maxBytes = 262144) {
  let fd;
  try {
    fd = fs.openSync(filePath, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
  } catch {
    return [];
  }
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile()) return [];
    const start = Math.max(0, stat.size - maxBytes);
    const length = stat.size - start;
    if (!length) return [];
    const buf = Buffer.alloc(length);
    const bytesRead = fs.readSync(fd, buf, 0, length, start);
    if (!bytesRead) return [];
    const lines = buf.subarray(0, bytesRead).toString('utf8').split('\n');
    if (start > 0) lines.shift();
    return lines.filter(Boolean).slice(-maxLines);
  } catch {
    return [];
  } finally {
    try { fs.closeSync(fd); } catch {}
  }
}

const TOOL_META_CATALOG = {
  computer_context: {
    title: '工作区环境与运行时策略探查',
    kind: 'CTX',
    canDo: [
      '返回容器 OS、Node 运行时及唯一允许的工作区根 /workspace',
      '实时反馈 file_read / file_write / command_execution 开关与挂载姿态',
      '声明本地并发上限（文件 4 / 命令 4）与单容器 2 GiB 内存 / 2 CPU 配额',
    ],
    limits: [
      '仅返回脱敏摘要与静态配额，不枚举工程目录树或文件内容',
      '只读探查工具，免人工审批但仍受 MCP 调度开关与作用域约束',
    ],
  },
  list_directory: {
    title: '目录项有界枚举',
    kind: 'READ',
    canDo: [
      '按文件系统顺序列出 /workspace 下单个已批准目录的直属条目与类型',
      '显式返回 truncated 标志提示是否触达 limit 上限',
    ],
    limits: [
      '条目数受 limit 限制（默认 200，硬上限 1000）且拒绝递归枚举',
      '严格拒绝跟随符号链接（symlink）与工作区外路径',
    ],
  },
  read_file: {
    title: 'UTF-8 文件分片读取',
    kind: 'READ',
    canDo: [
      '从字节偏移 offset 读取完整 UTF-8 字符边界切片并返回 next_offset',
      '回传当前文件 SHA-256 摘要供 write_file / edit_file / delete_file 做 CAS 校验',
    ],
    limits: [
      '单次最多读取 256 KiB（262,144 B，默认 64 KiB），文件整体上限 1 MiB',
      '拒绝二进制文件、非法 UTF-8 序列以及落在多字节字符中间的 offset',
    ],
  },
  search_files: {
    title: '工程文本与文件名检索',
    kind: 'READ',
    canDo: [
      '在已批准目录下检索字面量内容或文件名（支持大小写敏感开关）',
      '实时返回 truncated 与 budget_exhausted 提示检索是否提前截断',
    ],
    limits: [
      '固定跳过 .git、node_modules、.wrangler、符号链接及 >1 MiB 文件',
      '单次搜索受 128 目录、5,000 条目、2,000 文件、16 MiB 读取量及 5 秒预算限制',
    ],
  },
  write_file: {
    title: 'UTF-8 文件写入与覆盖保护',
    kind: 'WRITE',
    canDo: [
      '创建新 UTF-8 文本文件，或在显式声明 overwrite=true 时覆写既有文件',
      '支持传入 expected_sha256 检测读取后的并发修改冲突',
    ],
    limits: [
      '单文件正文上限 1 MiB UTF-8，且父目录必须已存在于工作区内',
      '须本机终端 approve 参数摘要放行；Windows 额外拒绝剥离自定义 NTFS ACL 的替换',
    ],
  },
  edit_file: {
    title: '唯一字面量精确替换',
    kind: 'WRITE',
    canDo: [
      '精确查找并替换文件中唯一一次出现的字面量文本片段（非正则）',
      '支持 expected_sha256 做乐观锁并发校验',
    ],
    limits: [
      '若 old_text 不存在、为空或出现多于一次则直接失败拒绝写入',
      '受单文件并发互斥锁、Windows NTFS ACL 保护与本机精确审批约束',
    ],
  },
  delete_file: {
    title: '单文件原子删除',
    kind: 'WRITE',
    canDo: [
      '在精确本机批准后删除工作区内的单个常规文件',
      '支持 expected_sha256 在删除前校验目标文件未发生意外变更',
    ],
    limits: [
      '绝不删除目录，也不支持任何递归或通配符批量删除',
      '符号链接与工作区外路径均在安全校验阶段被拦截',
    ],
  },
  exec_command: {
    title: '隔离容器 Bash 命令执行',
    kind: 'EXEC',
    canDo: [
      '在一次性只读镜像 Linux 容器中执行 sync 或 background 模式 Bash 命令',
      '支持通过 command_id 衔接 command_status / stop_command 管理长耗时构建与测试',
    ],
    limits: [
      '关闭写权限时容器内 /workspace 自动强制以 :readonly 只读绑定挂载',
      '非特权 UID/GID、--cap-drop ALL、不挂载宿主机目录/Docker socket/凭据；默认 --network none',
    ],
  },
  command_status: {
    title: '后台容器命令状态查询',
    kind: 'EXEC',
    canDo: [
      '查询由当前连接器会话发起的容器命令退出码、是否超时及有界输出增量',
      '独立于普通审批队列（控制面豁免人工审批），便于随时跟踪或收尾',
    ],
    limits: [
      '按发起方 OAuth clientId 严格隔离，无法查询其他客户端或旧会话的任务',
      '输出缓冲保留在内存且受容器单次最大输出预算约束',
    ],
  },
  stop_command: {
    title: '终止容器命令与进程树',
    kind: 'EXEC',
    canDo: [
      '在独立停止通道上立即中止由本连接器发起的目标容器及进程树',
      '即使工作区文件能力已全部锁定，仍允许对既有残留作业执行安全停止',
    ],
    limits: [
      '若无法确认 docker rm -f 成功销毁容器，系统立即触发沙盒闭锁拒接后续执行',
      '按客户端 ID 严格鉴权，单客户端停止并发上限为 2（总停止通道上限 4）',
    ],
  },
};

const NATIVE_TOOL_TITLES = {
  computer_context: '宿主运行环境与工作区',
  list_processes: '查看宿主进程',
  service_status: '查看已登记服务状态',
  start_service: '启动已登记服务',
  stop_service: '停止已登记服务',
};
const KNOWN_TOOL_NAMES = new Set(Object.keys(TOOL_CAPABILITY_GROUPS));

function emptyToolStats() {
  return {
    totalCalls: 0,
    successCount: 0,
    failureCount: 0,
    blockedCount: 0,
    pendingApprovalCount: 0,
    lastUsedAt: null,
    lastOutcome: null,
    lastDurationMs: null,
  };
}

function buildSampleArguments(def, native = false) {
  const sampleMap = {
    computer_context: {},
    list_directory: { path: '/workspace', limit: 200 },
    read_file: { path: '/workspace/README.md', offset: 0, max_bytes: 65536 },
    write_file: { path: '/workspace/example.txt', content: '<UTF-8 text>', overwrite: false },
    edit_file: { path: '/workspace/example.txt', old_text: '<exact literal>', new_text: '<replacement>' },
    delete_file: { path: '/workspace/example.txt', expected_sha256: '<64-hex sha256>' },
    search_files: { path: '/workspace', query: '<literal>', mode: 'content', limit: 100 },
    exec_command: { cmd: '<bash command>', cwd: '/workspace', mode: 'sync', timeout_ms: 30000 },
    command_status: { command_id: '<uuid>' },
    stop_command: { command_id: '<uuid>' },
  };
  if (!def?.external && Object.hasOwn(sampleMap, def?.name)) {
    const sample = sampleMap[def.name];
    if (native && sample.path) return { ...sample, path: sample.path === '/workspace' ? '.' : sample.path.slice('/workspace/'.length) };
    return sample;
  }
  const out = {};
  const rawProps = def?.inputSchema?.properties;
  if (!rawProps || typeof rawProps !== 'object' || Array.isArray(rawProps)) return out;
  let count = 0;
  for (const [k, s] of Object.entries(rawProps)) {
    if (count >= 64) break;
    if (!s || typeof s !== 'object' || Array.isArray(s)) continue;
    if (Array.isArray(s.enum) && s.enum.length) out[k] = s.enum[0];
    else if (s.type === 'integer' || s.type === 'number') out[k] = Number.isFinite(s.minimum) ? s.minimum : 1;
    else if (s.type === 'boolean') out[k] = false;
    else if (s.type === 'array') out[k] = [];
    else if (s.type === 'object') out[k] = {};
    else out[k] = '<value>';
    count += 1;
  }
  return out;
}

function stableLineEventKey(prefix, line, occMap) {
  const digest = crypto.createHash('sha256').update(line).digest('hex').slice(0, 12);
  const count = (occMap.get(digest) || 0) + 1;
  occMap.set(digest, count);
  return `${prefix}:${digest}:${count}`;
}

function collectTelemetryAndEvents(stateDir, pendingApprovals) {
  const events = [];
  const statsByTool = Object.fromEntries([...KNOWN_TOOL_NAMES].map(name => [name, emptyToolStats()]));
  const summaryStats = {
    totalAuditCalls: 0,
    totalAuditSuccess: 0,
    totalAuditFailed: 0,
    totalBlocked: 0,
    auditWindowLimit: 200,
  };
  const auditOcc = new Map();
  const connOcc = new Map();

  const updateRecency = (stat, time, outcome, durationMs = null) => {
    if (!stat.lastUsedAt || time > stat.lastUsedAt) {
      stat.lastUsedAt = time;
      stat.lastOutcome = outcome;
      stat.lastDurationMs = Number.isFinite(durationMs) ? durationMs : null;
    }
  };

  for (const line of readTailLines(path.join(stateDir, 'audit.jsonl'), 200)) {
    try {
      const raw = JSON.parse(line);
      if (!raw || typeof raw !== 'object') continue;
      const time = typeof raw.time === 'string' ? raw.time : '';
      if (!time) continue;
      if (typeof raw.tool === 'string') {
        const ok = raw.success === true;
        const durationMs = Number.isInteger(raw.durationMs) && raw.durationMs >= 0 ? raw.durationMs : null;
        const reason = typeof raw.reason === 'string' ? raw.reason.slice(0, 48) : (ok ? 'ok' : '');
        const mountMode = raw.mountMode === 'readwrite' || raw.mountMode === 'readonly' ? raw.mountMode : null;
        const mode = raw.mode === 'sync' || raw.mode === 'background' ? raw.mode : null;
        const network = raw.network === 'none' || raw.network === 'outbound' ? raw.network : null;
        const exitCode = Number.isInteger(raw.exitCode) ? raw.exitCode : null;
        const timedOut = typeof raw.timedOut === 'boolean' ? raw.timedOut : null;
        const cancelled = typeof raw.cancelled === 'boolean' ? raw.cancelled : null;

        const isRecognizedTool = KNOWN_TOOL_NAMES.has(raw.tool) || isValidExternalToolName(raw.tool);
        if (isRecognizedTool) {
          if (!Object.hasOwn(statsByTool, raw.tool)) statsByTool[raw.tool] = emptyToolStats();
          const st = statsByTool[raw.tool];
          st.totalCalls += 1;
          if (ok) st.successCount += 1;
          else st.failureCount += 1;
          summaryStats.totalAuditCalls += 1;
          if (ok) summaryStats.totalAuditSuccess += 1;
          else summaryStats.totalAuditFailed += 1;
          updateRecency(st, time, ok ? 'ok' : 'err', durationMs);
        }

        const detailParts = [];
        if (reason && reason !== 'ok') detailParts.push(reason);
        if (mode) detailParts.push(mode);
        if (network) detailParts.push('net=' + network);
        if (mountMode) detailParts.push(mountMode);
        if (exitCode !== null) detailParts.push('exit=' + exitCode);
        if (timedOut) detailParts.push('timeout');
        if (cancelled) detailParts.push('cancelled');
        if (durationMs !== null) detailParts.push(durationMs + 'ms');

        const meta = {};
        if (raw.executionMode === 'native' || raw.executionMode === 'docker') meta.executionMode = raw.executionMode;
        if (reason) meta.reason = reason;
        if (durationMs !== null) meta.durationMs = durationMs;
        if (mountMode) meta.mountMode = mountMode;
        if (mode) meta.mode = mode;
        if (network) meta.network = network;
        if (exitCode !== null) meta.exitCode = exitCode;
        if (timedOut !== null) meta.timedOut = timedOut;
        if (cancelled !== null) meta.cancelled = cancelled;
        if (typeof raw.serverId === 'string' && raw.serverId) meta.serverId = raw.serverId.slice(0, 48);
        for (const field of ['bytesRead', 'bytesWritten', 'stdoutBytes', 'stderrBytes', 'outputBytes']) {
          const count = raw[field] ?? raw.result?.[field];
          if (Number.isSafeInteger(count) && count >= 0) meta[field] = count;
        }

        events.push({
          key: stableLineEventKey('audit', line, auditOcc),
          time,
          source: 'audit',
          name: isRecognizedTool ? raw.tool : 'unknown',
          tone: ok ? 'ok' : 'err',
          label: ok ? '通过' : '拒绝',
          detail: detailParts.join(' · '),
          meta,
        });
      } else if (typeof raw.event === 'string') {
        events.push({
          key: stableLineEventKey('audit-ev', line, auditOcc),
          time,
          source: 'audit',
          name: raw.event.slice(0, 48),
          tone: 'err',
          label: '沙盒锁闭',
          detail: typeof raw.jobId === 'string' ? 'job=' + raw.jobId.slice(0, 12) : '',
          meta: typeof raw.jobId === 'string' ? { jobIdPrefix: raw.jobId.slice(0, 12) } : {},
        });
      }
    } catch { /* Ignore partial tail line */ }
  }

  for (const line of readTailLines(path.join(stateDir, 'connector.log'), 200)) {
    try {
      const raw = JSON.parse(line);
      if (!raw || typeof raw !== 'object') continue;
      const time = typeof raw.time === 'string' ? raw.time : '';
      const event = typeof raw.event === 'string' ? raw.event : '';
      if (!time || !event) continue;

      const recognizedTool = typeof raw.tool === 'string' && (KNOWN_TOOL_NAMES.has(raw.tool) || isValidExternalToolName(raw.tool))
        ? raw.tool
        : null;

      if (event === 'capability_blocked' && recognizedTool) {
        if (!Object.hasOwn(statsByTool, recognizedTool)) statsByTool[recognizedTool] = emptyToolStats();
        const st = statsByTool[recognizedTool];
        st.blockedCount += 1;
        summaryStats.totalBlocked += 1;
        updateRecency(st, time, 'blocked', null);
      }

      const CONNECTOR_EVENT_META = {
        connected: { tone: 'ok', label: '已连接' },
        disconnected: { tone: 'err', label: '已断开' },
        approval_required: { tone: 'info', label: '等待批准' },
        approval_granted: { tone: 'ok', label: '已批准一次' },
        approval_rejected: { tone: 'err', label: '已拒绝移除' },
        capability_changed: { tone: 'info', label: '策略变更' },
        capability_blocked: { tone: 'err', label: '策略拦截' },
        webui_auth: { tone: 'info', label: '安全认证' },
        service_action: { tone: 'info', label: '服务操作' },
        mcp_server_updated: { tone: 'info', label: 'MCP 保存' },
        mcp_server_imported: { tone: 'info', label: 'MCP 导入' },
        mcp_server_toggled: { tone: 'info', label: 'MCP 开关' },
        mcp_server_probed: { tone: 'info', label: 'MCP 探测' },
        mcp_server_deleted: { tone: 'info', label: 'MCP 移除' },
        plugin_secret_saved: { tone: 'ok', label: '写入插件密钥' },
        plugin_secret_deleted: { tone: 'warn', label: '删除插件密钥' },
        fencing_policy_saved: { tone: 'ok', label: '更新围栏策略' },
        fencing_dry_run: { tone: 'info', label: '围栏离线测试' },
        fencing_cache_refreshed: { tone: 'info', label: '刷新防泄漏缓存' },
        fencing_doctor_checked: { tone: 'info', label: '围栏自检' },
      };
      const evMeta = CONNECTOR_EVENT_META[event] || { tone: 'info', label: event };
      const tone = event === 'mcp_server_probed' && typeof raw.outcome === 'string' && raw.outcome.startsWith('ok')
        ? 'ok'
        : event === 'fencing_dry_run'
          ? (raw.outcome === 'pass' ? 'ok' : raw.outcome === 'violation' ? 'err' : 'warn')
          : (event === 'fencing_cache_refreshed' || event === 'fencing_doctor_checked') && typeof raw.outcome === 'string'
            ? (raw.outcome === 'ok' ? 'ok' : 'warn')
            : event === 'webui_auth' && typeof raw.outcome === 'string' && raw.outcome.endsWith('_failed')
              ? 'warn'
              : evMeta.tone;
      const label = evMeta.label;

      const meta = {};
      const detailParts = [];
      if (typeof raw.route === 'string') { meta.route = raw.route.slice(0, 32); detailParts.push(meta.route); }
      if (typeof raw.serverId === 'string') { meta.serverId = raw.serverId.slice(0, 48); detailParts.push('mcp:' + meta.serverId); }
      if (typeof raw.tool === 'string') {
        meta.tool = recognizedTool || 'unknown';
        detailParts.push(meta.tool);
      }
      if (typeof raw.capability === 'string') { meta.capability = raw.capability.slice(0, 64); detailParts.push(meta.capability); }
      if (typeof raw.approvalIdShort === 'string') { meta.approvalIdShort = raw.approvalIdShort.slice(0, 12); detailParts.push('id=' + meta.approvalIdShort); }
      if (Number.isInteger(raw.code)) { meta.code = raw.code; detailParts.push(`code=${raw.code}`); }
      else if (typeof raw.code === 'string') { meta.code = raw.code.slice(0, 32); detailParts.push(meta.code); }
      if (Number.isInteger(raw.status)) { meta.status = raw.status; detailParts.push(`HTTP ${raw.status}`); }
      if (typeof raw.mode === 'string') { meta.mode = raw.mode.slice(0, 40); detailParts.push(meta.mode); }
      if (typeof raw.outcome === 'string') { meta.outcome = raw.outcome.slice(0, 40); detailParts.push(meta.outcome); }

      events.push({
        key: stableLineEventKey('conn', line, connOcc),
        time,
        source: 'connector',
        name: event.slice(0, 48),
        tone,
        label,
        detail: detailParts.filter(Boolean).join(' · '),
        meta,
      });
    } catch { /* Ignore partial tail line */ }
  }

  for (const item of pendingApprovals?.items || []) {
    if (item?.tool && (Object.hasOwn(statsByTool, item.tool) || isValidExternalToolName(item.tool))) {
      if (!Object.hasOwn(statsByTool, item.tool)) statsByTool[item.tool] = emptyToolStats();
      statsByTool[item.tool].pendingApprovalCount += 1;
    }
  }

  events.sort((a, b) => (a.time < b.time ? 1 : a.time > b.time ? -1 : 0));
  return { events: events.slice(0, 60), statsByTool, summaryStats };
}

const approvalFileCache = new Map();

function purgeApprovalCachePrefix(dir) {
  const prefix = dir + path.sep;
  for (const cachedPath of [...approvalFileCache.keys()]) {
    if (cachedPath.startsWith(prefix)) approvalFileCache.delete(cachedPath);
  }
}

function readPendingApprovalsMetadata(stateDir) {
  const dir = path.join(stateDir, 'approvals');
  const now = Date.now();
  const items = [];
  const seenPaths = new Set();
  try {
    const dirStat = fs.lstatSync(dir);
    if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
      purgeApprovalCachePrefix(dir);
      return { pendingCount: 0, items: [] };
    }
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (!entry.isFile() || !entry.name.endsWith('.request.json')) continue;
      const filePath = path.join(dir, entry.name);
      seenPaths.add(filePath);
      try {
        const st = fs.lstatSync(filePath, { bigint: true });
        if (st.isSymbolicLink() || !st.isFile() || Number(st.size) > MAX_RECORD_BYTES) continue;
        const preSig = `${st.dev}:${st.ino}:${st.size}:${st.mtimeNs}:${st.ctimeNs}`;
        let raw;
        const cached = approvalFileCache.get(filePath);
        if (cached && cached.sig === preSig) {
          raw = cached.raw;
        } else {
          let postSig = preSig;
          const fd = fs.openSync(filePath, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
          try {
            const fst = fs.fstatSync(fd, { bigint: true });
            if (!fst.isFile() || Number(fst.size) > MAX_RECORD_BYTES) continue;
            postSig = `${fst.dev}:${fst.ino}:${fst.size}:${fst.mtimeNs}:${fst.ctimeNs}`;
            raw = JSON.parse(fs.readFileSync(fd, 'utf8'));
          } finally {
            fs.closeSync(fd);
          }
          if (approvalFileCache.size > 512) approvalFileCache.clear();
          approvalFileCache.set(filePath, { sig: postSig, raw });
        }
        const expiresAt = Number(raw?.expiresAt);
        if (!Number.isFinite(expiresAt) || expiresAt <= now) continue;
        const identified = REQUEST_FILE.exec(entry.name);
        if (identified && validRequest(raw, identified[1], now)) {
          const rawTool = typeof raw.request?.params?.name === 'string' ? raw.request.params.name : '';
          const tool = (Object.hasOwn(TOOL_CAPABILITY_GROUPS, rawTool) || isValidExternalToolName(rawTool)) ? rawTool : 'unknown';
          const approvedFile = path.join(dir, `${raw.id}.approved.json`);
          const apStat = fs.lstatSync(approvedFile, { throwIfNoEntry: false });
          const alreadyApproved = Boolean(apStat && !apStat.isSymbolicLink() && apStat.isFile() && apStat.size <= 512);
          items.push({
            id: raw.id,
            idShort: raw.id.slice(0, 8),
            tool,
            ...(raw.request?.execution?.mode === 'native' && { executionMode: 'native' }),
            clientId: typeof raw.request?.authorization?.clientId === 'string'
              ? safeText(raw.request.authorization.clientId.slice(0, 128))
              : '',
            hash: typeof raw.hash === 'string' ? raw.hash : '',
            createdAt: new Date(raw.createdAt).toISOString(),
            expiresAt: new Date(expiresAt).toISOString(),
            alreadyApproved,
            approvable: !alreadyApproved,
          });
        } else {
          const rawTool = typeof raw?.tool === 'string' ? raw.tool
            : typeof raw?.body?.params?.name === 'string' ? raw.body.params.name : '';
          const tool = (Object.hasOwn(TOOL_CAPABILITY_GROUPS, rawTool) || isValidExternalToolName(rawTool)) ? rawTool : 'unknown';
          const id = typeof raw?.id === 'string' ? raw.id : entry.name.replace(/\.request\.json$/, '');
          items.push({
            idShort: safeText(id.slice(0, 8)),
            tool,
            approvable: false,
            expiresAt: new Date(expiresAt).toISOString(),
          });
        }
      } catch { /* Skip unreadable partial request */ }
    }
    for (const cachedPath of [...approvalFileCache.keys()]) {
      if (cachedPath.startsWith(dir + path.sep) && !seenPaths.has(cachedPath)) {
        approvalFileCache.delete(cachedPath);
      }
    }
  } catch {
    purgeApprovalCachePrefix(dir);
  }
  items.sort((a, b) => (a.expiresAt < b.expiresAt ? -1 : a.expiresAt > b.expiresAt ? 1 : 0));
  return { pendingCount: items.length, items: items.slice(0, 64) };
}

async function defaultGatewayProbe(origin) {
  if (!origin) return { reachable: false, status: null, latencyMs: null };
  let parsed;
  try {
    parsed = new URL('/healthz', origin);
  } catch {
    return { reachable: false, status: null, latencyMs: null };
  }
  if (parsed.username || parsed.password) return { reachable: false, status: null, latencyMs: null };
  const mod = parsed.protocol === 'https:' ? https : parsed.protocol === 'http:' ? http : null;
  if (!mod) return { reachable: false, status: null, latencyMs: null };
  if (parsed.protocol === 'http:' && !['127.0.0.1', 'localhost', '[::1]'].includes(parsed.hostname)) {
    return { reachable: false, status: null, latencyMs: null };
  }
  const startedAt = Date.now();
  return new Promise(resolve => {
    const req = mod.get(parsed, { timeout: 2500, ...(parsed.protocol === 'https:' ? OUTBOUND_TLS_OPTIONS : {}) }, res => {
      res.resume();
      resolve({
        reachable: (res.statusCode >= 200 && res.statusCode < 500) || res.statusCode === 503,
        status: res.statusCode ?? null,
        latencyMs: Date.now() - startedAt,
      });
    });
    req.on('timeout', () => { req.destroy(); resolve({ reachable: false, status: null, latencyMs: null }); });
    req.on('error', () => resolve({ reachable: false, status: null, latencyMs: null }));
  });
}

async function defaultDockerProbe(config, stateDir) {
  const dockerPath = config?.sandbox?.dockerPath;
  const context = config?.sandbox?.context || 'default';
  if (!dockerPath || !path.isAbsolute(dockerPath) || !/^[a-zA-Z0-9._-]{1,64}$/.test(context)) {
    return { dockerOk: false, runningContainers: [] };
  }
  const label = crypto.createHash('sha256').update(stateDir.toLowerCase()).digest('hex').slice(0, 24);
  try {
    const { stdout } = await execFileAsync(
      dockerPath,
      ['--context', context, 'ps', '--filter', `label=cbnv.agentdock.install=${label}`, '--format', '{{.ID}}\t{{.Status}}'],
      { timeout: 3000, windowsHide: true, env: sanitizedToolEnv() },
    );
    const runningContainers = stdout
      .split('\n')
      .map(line => line.trim())
      .filter(Boolean)
      .slice(0, 8)
      .map(line => {
        const [id = '', ...statusParts] = line.split('\t');
        return { id: id.slice(0, 12), status: statusParts.join(' ') || 'running' };
      });
    return { dockerOk: true, runningContainers };
  } catch {
    return { dockerOk: false, runningContainers: [] };
  }
}

async function defaultSystemdProbe() {
  if (process.platform !== 'linux') {
    return { supported: false, installed: false, enabled: false, active: false, bridgeEnabled: false, bridgeActive: false, webuiEnabled: false, linger: false };
  }
  const unitDir = path.join(os.homedir(), '.config', 'systemd', 'user');
  const bridgeUnit = path.join(unitDir, 'agentdock-bridge.service');
  const webuiUnit = path.join(unitDir, 'agentdock-webui.service');
  const installed = fs.existsSync(bridgeUnit);
  const env = sanitizedToolEnv();
  const runCheck = async args => {
    try {
      const { stdout } = await execFileAsync('systemctl', args, { timeout: 2000, env });
      return stdout.trim();
    } catch (error) {
      return String(error?.stdout || '').trim();
    }
  };
  const [bridgeEnabledOut, bridgeActiveOut, webuiEnabledOut] = await Promise.all([
    runCheck(['--user', 'is-enabled', 'agentdock-bridge.service']),
    runCheck(['--user', 'is-active', 'agentdock-bridge.service']),
    fs.existsSync(webuiUnit) ? runCheck(['--user', 'is-enabled', 'agentdock-webui.service']) : Promise.resolve('disabled'),
  ]);
  let linger = false;
  try {
    const user = os.userInfo().username;
    const { stdout } = await execFileAsync('loginctl', ['show-user', user, '-p', 'Linger', '--value'], { timeout: 2000, env });
    linger = stdout.trim() === 'yes';
  } catch {}
  return {
    supported: true,
    installed,
    bridgeEnabled: bridgeEnabledOut === 'enabled',
    bridgeActive: bridgeActiveOut === 'active',
    webuiEnabled: webuiEnabledOut === 'enabled',
    enabled: bridgeEnabledOut === 'enabled',
    active: bridgeActiveOut === 'active',
    linger,
  };
}

function readBoundedJsonNoFollowSync(filePath, maxBytes = 65536) {
  const fd = fs.openSync(filePath, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile() || st.size > maxBytes) throw new Error('Invalid metadata file.');
    const buf = Buffer.allocUnsafe(maxBytes + 1);
    let total = 0;
    while (total < buf.length) {
      const n = fs.readSync(fd, buf, total, buf.length - total, total);
      if (!n) break;
      total += n;
    }
    if (total > maxBytes) throw new Error('Metadata file too large.');
    return JSON.parse(buf.subarray(0, total).toString('utf8'));
  } finally {
    fs.closeSync(fd);
  }
}

function readSecretBackendLabel(stateDir) {
  if (process.platform === 'win32') return 'dpapi';
  try {
    const meta = readBoundedJsonNoFollowSync(path.join(stateDir, SECRET_META_FILE));
    return typeof meta?.backend === 'string' ? meta.backend : 'unknown';
  } catch {
    return 'unknown';
  }
}

function readNodeVersionLabel(config) {
  if (typeof config?.nodeRoot !== 'string' || typeof config?.nodePath !== 'string') return process.version;
  const match = path.basename(path.dirname(path.dirname(config.nodePath))).match(/node-v([\d.]+)/);
  return match ? match[1] : process.version;
}

export async function collectStatusSnapshot({
  stateDir,
  runtimeRoot,
  requirePrivateState = false,
  passkeyDetector = detectHostPasskeySupport,
  gatewayProbe = defaultGatewayProbe,
  dockerProbe = defaultDockerProbe,
  systemdProbe = defaultSystemdProbe,
  blockedOrigins = [],
}) {
  const configPath = path.join(stateDir, 'config.json');
  const config = readTrustedJsonFile(configPath, requirePrivateState);
  const workspaceRoots = loadWorkspaceRootsFromStateConfig(stateDir);
  assertConfigOutsideWorkspace(configPath, workspaceRoots);
  const configAllowExec = config?.allowExec === true;
  const capabilities = readCapabilitiesSync(stateDir, { configAllowExec, workspaceRoots, requirePrivateState });
  const authRecord = readWebUiAuthSync(stateDir, { workspaceRoots, passkeyDetector, requirePrivateState });
  const mcpServers = publicMcpRegistrySnapshot(stateDir, { workspaceRoots, blockedOrigins, requirePrivateState });

  const supervisorSource = config?.sourceRoot
    ? path.join(path.resolve(config.sourceRoot), 'scripts', 'host-cli.mjs')
    : path.join(runtimeRoot, 'scripts', 'host-cli.mjs');
  const connectorSource = config?.sourceRoot
    ? path.join(path.resolve(config.sourceRoot), 'local', 'connector.mjs')
    : path.join(runtimeRoot, 'local', 'connector.mjs');

  const supProc = isProcessAliveCrossPlatform(path.join(stateDir, 'supervisor.json'), supervisorSource);
  const connProc = isProcessAliveCrossPlatform(path.join(stateDir, 'connector-process.json'), connectorSource);
  let connectorStatus = null;
  try {
    connectorStatus = readBoundedJsonNoFollowSync(path.join(stateDir, 'connector-status.json'));
  } catch {}

  const reportAge = Date.now() - Date.parse(connectorStatus?.updatedAt);
  const connectorKernel = connProc && connectorStatus?.pid === connProc.pid &&
    reportAge >= 0 && reportAge <= 120000 && connectorStatus.kernel?.connected === true
    ? connectorStatus.kernel : null;
  const native = config?.executionMode === 'native';
  const [gateway, docker, systemd] = await Promise.all([
    gatewayProbe(config?.origin),
    native ? null : dockerProbe(config, stateDir),
    systemdProbe(),
  ]);

  const approvals = readPendingApprovalsMetadata(stateDir);
  const { events, statsByTool, summaryStats } = collectTelemetryAndEvents(stateDir, approvals);
  const services = native ? config.nativeServices || [] : [];
  const tools = native ? buildNativeTools(services) : buildSandboxTools(config?.sandbox?.allowOutbound === true);

  const effectiveTools = tools.map(def => {
    const group = TOOL_CAPABILITY_GROUPS[def.name] || 'other';
    const verdict = isToolEnabled(def.name, capabilities, { configAllowExec });
    const meta = TOOL_META_CATALOG[def.name] || { title: def.name, kind: group === 'fileRead' ? 'READ' : group.toUpperCase(), canDo: [], limits: [] };
    const props = def.inputSchema?.properties || {};
    const requiredSet = new Set(Array.isArray(def.inputSchema?.required) ? def.inputSchema.required : []);
    const parameters = Object.entries(props).map(([paramName, schema]) => ({
      name: paramName,
      type: schema.type || 'string',
      required: requiredSet.has(paramName),
      description: schema.description || '',
      enumValues: Array.isArray(schema.enum) ? schema.enum : null,
      minimum: Number.isFinite(schema.minimum) ? schema.minimum : null,
      maximum: Number.isFinite(schema.maximum) ? schema.maximum : null,
    }));

    return {
      name: def.name,
      title: (native && NATIVE_TOOL_TITLES[def.name]) || meta.title,
      group,
      kind: meta.kind,
      enabled: verdict.enabled,
      individuallyDisabled: capabilities.tools?.[def.name] === false,
      disabledReason: verdict.enabled ? null : verdict.reason,
      description: def.description || '',
      scopes: getToolScopes(def.name),
      requiresApproval: !APPROVAL_EXEMPT_TOOLS.has(def.name),
      annotations: {
        readOnlyHint: Boolean(def.annotations?.readOnlyHint),
        destructiveHint: Boolean(def.annotations?.destructiveHint),
        idempotentHint: Boolean(def.annotations?.idempotentHint),
        openWorldHint: Boolean(def.annotations?.openWorldHint),
      },
      canDo: native ? [def.description] : meta.canDo,
      limits: native ? [] : meta.limits,
      parameters,
      sampleCall: {
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/call',
        params: {
          name: def.name,
          arguments: buildSampleArguments(def, native),
        },
      },
      stats: statsByTool[def.name] || emptyToolStats(),
    };
  });

  for (const srv of mcpServers.items) {
    for (const tool of srv.tools) {
      const rawProps = tool.inputSchema?.properties;
      const propsEntries = rawProps && typeof rawProps === 'object' && !Array.isArray(rawProps)
        ? Object.entries(rawProps).slice(0, 64)
        : [];
      const requiredSet = new Set(Array.isArray(tool.inputSchema?.required) ? tool.inputSchema.required : []);
      const parameters = propsEntries
        .filter(([, schema]) => schema && typeof schema === 'object' && !Array.isArray(schema))
        .map(([paramName, schema]) => ({
          name: paramName,
          type: typeof schema.type === 'string' ? schema.type : 'string',
          required: requiredSet.has(paramName),
          description: typeof schema.description === 'string' ? schema.description : '',
          enumValues: Array.isArray(schema.enum) ? schema.enum : null,
          minimum: Number.isFinite(schema.minimum) ? schema.minimum : null,
          maximum: Number.isFinite(schema.maximum) ? schema.maximum : null,
        }));
      effectiveTools.push({
        name: tool.fullName,
        rawToolName: tool.name,
        external: true,
        serverId: srv.id,
        serverName: srv.name,
        serverEnabled: srv.enabled,
        title: tool.title || ('第三方 MCP · ' + srv.name),
        group: 'mcp',
        kind: 'MCP',
        enabled: tool.enabled,
        individuallyDisabled: tool.individuallyDisabled,
        disabledReason: tool.enabled
          ? null
          : (!srv.enabled
              ? `第三方 MCP 服务 "${srv.name}" 当前已停用。`
              : `该第三方 MCP 工具（${tool.name}）已在本地设置中单独停用。`),
        description: tool.description || tool.name,
        scopes: ['computer:read', 'computer:write', 'computer:execute'],
        requiresApproval: true,
        annotations: {
          readOnlyHint: false,
          destructiveHint: true,
          idempotentHint: false,
          openWorldHint: true,
        },
        canDo: [
          `经由 LoomWard 聚合调用第三方 MCP 服务「${srv.name}」（${srv.transport.toUpperCase()}）的工具 ${tool.name}`,
          '服务配置与密钥单独保存于挂载工作区之外的 0600 私有文件，修改后实时生效无需重启连接器',
        ],
        limits: [
          '注意：第三方 MCP 在 Docker 容器沙盒之外运行（宿主机 stdio 子进程或外部 HTTP 端点），不受容器文件系统/网络隔离限制',
          '每次调用仍强制经由本机控制台复核或终端 approve 精确批准（绑定完整参数摘要）',
          `受 ${Math.round((srv.timeoutMs || 30000) / 1000)} 秒超时、2 MiB 载荷上限与 24 小时防重放账本约束`,
        ],
        parameters,
        sampleCall: {
          jsonrpc: '2.0',
          id: 1,
          method: 'tools/call',
          params: {
            name: tool.fullName,
            arguments: buildSampleArguments({ ...tool, external: true }),
          },
        },
        stats: statsByTool[tool.fullName] || emptyToolStats(),
      });
    }
  }

  return {
    observedAt: new Date().toISOString(),
    executionMode: native ? 'native' : 'docker',
    ...(native && { native: { roots: [...new Set(config.roots || [])], services } }),
    security: publicWebUiAuthSummary(authRecord),
    daemon: {
      supervisorAlive: Boolean(supProc),
      supervisorPid: supProc?.pid ?? null,
      connectorAlive: Boolean(connProc),
      connectorPid: connProc?.pid ?? null,
      online: Boolean(connProc && connectorStatus?.online === true),
      ...(connectorKernel && { kernel: connectorKernel }),
      statusUpdatedAt: typeof connectorStatus?.updatedAt === 'string' ? connectorStatus.updatedAt : null,
      origin: typeof config?.origin === 'string' ? config.origin : null,
      gatewayReachable: Boolean(gateway?.reachable),
      gatewayStatus: gateway?.status ?? null,
      gatewayLatencyMs: gateway?.latencyMs ?? null,
    },
    capabilities: {
      fileRead: capabilities.fileRead,
      fileWrite: capabilities.fileWrite,
      allowExec: capabilities.allowExec,
      updatedAt: capabilities.updatedAt,
      error: capabilities.error,
      mountMode: native ? null : capabilities.error ? 'locked' : capabilities.fileWrite ? 'readwrite' : 'readonly',
      effectiveTools,
    },
    mcpServers,
    sandbox: {
      workspace: Array.isArray(config?.roots) && config.roots[0] ? config.roots[0] : null,
      configAllowExec,
      requireLocalApproval: config?.requireLocalApproval === true,
      nodeVersion: readNodeVersionLabel(config),
      secretBackend: readSecretBackendLabel(stateDir),
      ...(!native && {
        imageDigest: typeof config?.sandbox?.image === 'string' ? config.sandbox.image : null,
        imageShort: typeof config?.sandbox?.image === 'string' ? config.sandbox.image.slice(0, 19) : null,
        dockerContext: typeof config?.sandbox?.context === 'string' ? config.sandbox.context : null,
        allowOutbound: config?.sandbox?.allowOutbound === true,
        dockerOk: Boolean(docker?.dockerOk),
        runningContainers: Array.isArray(docker?.runningContainers) ? docker.runningContainers : [],
      }),
    },
    systemd,
    approvals,
    telemetry: summaryStats,
    events,
  };
}

export function defaultServiceController(stateDir, systemdProbe = defaultSystemdProbe, requirePrivateState = true) {
  const env = sanitizedToolEnv();
  const validatePosixWrapper = (wrapper, label) => {
    let st;
    try {
      st = fs.lstatSync(wrapper);
    } catch {
      const err = new Error(`Service wrapper "${label}" is not installed.`);
      err.status = 400;
      throw err;
    }
    if (st.isSymbolicLink() || !st.isFile()) {
      const err = new Error(`Service wrapper "${label}" must be a regular non-linked file.`);
      err.status = 400;
      throw err;
    }
    if (requirePrivateState) {
      assertTrustedBinary(wrapper);
    }
    return wrapper;
  };
  const runWrapper = async (baseName, timeout) => {
    if (process.platform === 'win32') {
      const cmdFile = path.join(stateDir, baseName === 'stop' ? 'Stop.cmd' : 'Start.cmd');
      let st;
      try {
        st = fs.lstatSync(cmdFile);
      } catch {
        const err = new Error(`Service script "${path.basename(cmdFile)}" is not installed.`);
        err.status = 400;
        throw err;
      }
      if (st.isSymbolicLink() || !st.isFile() || /[&|<>^%()!"]/.test(cmdFile)) {
        const err = new Error(`Service script "${path.basename(cmdFile)}" failed safety checks.`);
        err.status = 400;
        throw err;
      }
      const cmdExe = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'cmd.exe');
      await execFileAsync(cmdExe, ['/d', '/c', cmdFile], { timeout, windowsHide: true, env });
      return;
    }
    const wrapper = validatePosixWrapper(path.join(stateDir, baseName), baseName);
    await execFileAsync(wrapper, [], { timeout, env });
  };

  return async action => {
    const sys = await systemdProbe();
    if (action === 'enable-autostart') {
      if (!sys.supported) {
        const err = new Error('systemd user services are only supported on Linux.');
        err.status = 400;
        throw err;
      }
      if (!sys.installed) {
        const svcPath = path.join(stateDir, 'service');
        if (!fs.existsSync(svcPath)) {
          const err = new Error('systemd user units are not installed; run ~/.agentdock-bridge/service install first.');
          err.status = 400;
          throw err;
        }
        const validated = validatePosixWrapper(svcPath, 'service');
        await execFileAsync(validated, ['enable'], { timeout: 30000, env });
      } else {
        const unitDir = path.join(os.homedir(), '.config', 'systemd', 'user');
        const units = ['agentdock-bridge.service', fs.existsSync(path.join(unitDir, 'agentdock-webui.service')) ? 'agentdock-webui.service' : null].filter(Boolean);
        await execFileAsync('systemctl', ['--user', 'enable', ...units], { timeout: 25000, env });
      }
      return;
    }
    if (action === 'disable-autostart') {
      if (!sys.supported) {
        const err = new Error('systemd user services are only supported on Linux.');
        err.status = 400;
        throw err;
      }
      if (!sys.installed) {
        const err = new Error('systemd user units are not installed.');
        err.status = 400;
        throw err;
      }
      const unitDir = path.join(os.homedir(), '.config', 'systemd', 'user');
      const units = ['agentdock-bridge.service', fs.existsSync(path.join(unitDir, 'agentdock-webui.service')) ? 'agentdock-webui.service' : null].filter(Boolean);
      await execFileAsync('systemctl', ['--user', 'disable', ...units], { timeout: 25000, env });
      return;
    }
    if (sys.supported && sys.installed && (sys.enabled || sys.active || !fs.existsSync(path.join(stateDir, 'start')))) {
      await execFileAsync('systemctl', ['--user', action, 'agentdock-bridge.service'], { timeout: 25000, env });
    } else if (action === 'restart') {
      await runWrapper('stop', 25000).catch(() => {});
      await runWrapper('start', 15000);
    } else {
      await runWrapper(action === 'stop' ? 'stop' : 'start', 25000);
    }
    if (action === 'start' || action === 'restart') {
      const deadline = Date.now() + 2000;
      const supFile = path.join(stateDir, 'supervisor.json');
      while (Date.now() < deadline && !fs.existsSync(supFile)) {
        await new Promise(resolve => setTimeout(resolve, 100));
      }
    }
  };
}
