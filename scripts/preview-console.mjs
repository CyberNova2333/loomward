#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-only
// This file is part of LoomWard (织盾) and is licensed under GNU AGPLv3 with Additional Terms (see LICENSE and LICENSE-ADDITIONAL_TERMS-zh-CN.md; ref: LICENSE-ADDITIONAL_TERMS-en.md).
// Zero-initialization ephemeral local loopback preview launcher (`pnpm run preview`).
// Runs ONLY on 127.0.0.1 inside an isolated temporary state directory; never used by installed production daemons.
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { startLoomWardDaemon } from '../packages/host/src/daemon.mjs';
import { writeAntileakConfigSync } from '../local/antileak-config.mjs';

function parsePortValue(raw) {
  if (typeof raw !== 'string' || !/^\d+$/.test(raw)) {
    throw new Error('Invalid --port argument; expected integer 0..65535.');
  }
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 0 || n > 65535) {
    throw new Error('Invalid --port argument; expected integer 0..65535.');
  }
  return n;
}

export function parsePreviewArgs(argv = process.argv.slice(2)) {
  let consolePort = 0;
  let help = false;
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--port') {
      if (i + 1 >= argv.length) {
        throw new Error('Missing value for --port; expected integer 0..65535.');
      }
      consolePort = parsePortValue(argv[++i]);
    } else if (arg.startsWith('--port=')) {
      consolePort = parsePortValue(arg.slice('--port='.length));
    } else if (arg === '--help' || arg === '-h') {
      help = true;
    } else {
      throw new Error(`Unknown preview argument: ${arg}`);
    }
  }
  return { consolePort, help };
}

export async function startPreviewConsole({
  consolePort = 0,
  host = '127.0.0.1',
  rootDir = path.resolve(import.meta.dirname, '..'),
  tempParentDir = os.homedir(),
  daemonStarter = startLoomWardDaemon,
} = {}) {
  const requirePrivateState = process.platform !== 'win32';
  const base = await fs.mkdtemp(path.join(tempParentDir, '.loomward-preview-'));
  let daemon = null;
  try {
    if (process.platform !== 'win32') {
      await fs.chmod(base, 0o700);
    }
    const stateDir = path.join(base, 'state');
    const workspace = path.join(base, 'workspace');
    await fs.mkdir(stateDir, { mode: 0o700 });
    await fs.mkdir(workspace, { mode: 0o700 });

    await fs.writeFile(
      path.join(workspace, 'README.md'),
      '# LoomWard Local Preview Workspace (Read-Only Demo)\n',
      { mode: 0o600 },
    );
    await fs.writeFile(path.join(stateDir, 'config.json'), JSON.stringify({
      origin: 'https://preview.example.test',
      roots: [workspace],
      defaultCwd: workspace,
      allowExec: false,
      allowOutbound: false,
      requireLocalApproval: true,
    }, null, 2), { mode: 0o600 });
    await fs.writeFile(path.join(stateDir, 'secrets.meta.json'), JSON.stringify({ backend: 'posix-file' }), { mode: 0o600 });
    await fs.writeFile(path.join(stateDir, 'secrets.json'), JSON.stringify({
      bridgeToken: `preview-${crypto.randomBytes(24).toString('hex')}`,
      ownerPasswordHash: 'pbkdf2-sha256$100000$preview$hash',
    }), { mode: 0o600 });

    // Seed sample sanitized audit telemetry & synthetic offline antileak cache
    await fs.writeFile(path.join(stateDir, 'audit.jsonl'), [
      JSON.stringify({ time: new Date(Date.now() - 45_000).toISOString(), tool: 'read_file', success: true, reason: 'ok', durationMs: 14, mountMode: 'readonly', bytesRead: 2048 }),
      JSON.stringify({ time: new Date(Date.now() - 12_000).toISOString(), tool: 'exec_command', success: true, reason: 'ok', durationMs: 36, mountMode: 'readonly', mode: 'sync', network: 'none', exitCode: 0, stdoutBytes: 256, stderrBytes: 0 }),
    ].join('\n') + '\n', { mode: 0o600 });

    const nowSec = Math.floor(Date.now() / 1000);
    await fs.mkdir(path.join(stateDir, 'antileak'), { recursive: true, mode: 0o700 });
    await fs.writeFile(path.join(stateDir, 'antileak', 'private-repos.json'), JSON.stringify({
      generated_at: nowSec,
      expires_at: nowSec + 28800,
      status: 'fresh',
      sources: ['preview-seed'],
      owners: ['preview-org'],
      private: ['preview-org/internal-demo-repo'],
      patterns: [],
    }), { mode: 0o600 });

    writeAntileakConfigSync(stateDir, {
      expectedOwners: ['preview-org'],
      privateCacheTtl: 28800,
    }, { workspaceRoots: [workspace], requirePrivateState });

    daemon = await daemonStarter({
      rootDir,
      stateDir,
      origin: 'https://preview.example.test',
      workspaceRoots: [workspace],
      allowExec: false,
      sandboxRuntime: {
        async handleRpc(body) {
          if (body.method === 'initialize') {
            return { jsonrpc: '2.0', id: body.id ?? null, result: { protocolVersion: '2025-11-25', serverInfo: { name: 'preview', version: '1' } } };
          }
          if (body.method === 'tools/list') {
            return { jsonrpc: '2.0', id: body.id ?? null, result: { tools: [] } };
          }
          return { jsonrpc: '2.0', id: body.id ?? null, result: { content: [{ type: 'text', text: 'preview-ok' }] } };
        },
        async close() {},
        isClosed: () => false,
      },
      relay: { autoStart: false },
      enableMcpHub: false,
      enableAntileak: 'auto',
      secretLoader: () => ({ bridgeToken: `preview-${crypto.randomBytes(16).toString('hex')}` }),
      approvals: { authorize: async () => ({ approved: true, id: 'apr-preview', expiresAt: Date.now() + 60_000 }) },
      consoleConfig: {
        enabled: true,
        host,
        consolePort,
        previewAutoSession: true,
        enableControlSocket: false,
        requirePrivateState,
        // Strictly offline preview mocks: never spawn host stdio MCP commands, outbound HTTPS probes, Docker, or systemd.
        mcpProber: async () => ({
          ok: false,
          latencyMs: 1,
          error: 'Offline preview mode: external MCP probing is disabled.',
        }),
        gatewayProbe: async () => ({
          reachable: false,
          status: null,
          latencyMs: null,
        }),
        dockerProbe: async () => ({
          dockerOk: false,
          runningContainers: [],
        }),
        systemdProbe: async () => ({
          supported: false,
          installed: false,
          enabled: false,
          active: false,
          bridgeEnabled: false,
          bridgeActive: false,
          webuiEnabled: false,
          linger: false,
        }),
        passkeyDetector: () => ({ supported: false, reason: 'preview-offline' }),
        serviceController: async () => {
          const err = new Error('Offline preview mode: host service actions are disabled.');
          err.status = 403;
          throw err;
        },
      },
    });

    const consoleSvc = daemon.control.getService('console:loopback');
    let stopped = false;
    const stop = async () => {
      if (stopped) return;
      stopped = true;
      await daemon.stop().catch(() => {});
      await fs.rm(base, { recursive: true, force: true }).catch(() => {});
    };

    return {
      base,
      stateDir,
      workspace,
      daemon,
      url: consoleSvc.url,
      port: consoleSvc.port,
      stop,
    };
  } catch (error) {
    if (daemon) {
      await daemon.stop().catch(() => {});
    }
    await fs.rm(base, { recursive: true, force: true }).catch(() => {});
    throw error;
  }
}

async function main() {
  const { consolePort, help } = parsePreviewArgs(process.argv.slice(2));
  if (help) {
    console.log('Usage: node scripts/preview-console.mjs [--port <18797|0>] [--port=<18797|0>]');
    return;
  }
  const preview = await startPreviewConsole({ consolePort });
  console.log(JSON.stringify({
    status: 'PREVIEW_READY',
    url: preview.url,
    previewAutoSession: true,
    workspace: preview.workspace,
    note: '本地预览模式（免初始化引导码与密码）；直接在浏览器打开 url 即可访问，Ctrl+C 退出并清理临时目录。',
  }, null, 2));

  const shutdown = async () => {
    await preview.stop();
    process.exit(0);
  };
  process.once('SIGINT', () => void shutdown());
  process.once('SIGTERM', () => void shutdown());
}

const isMain = Boolean(process.argv[1]) && path.resolve(process.argv[1]) === path.resolve(import.meta.filename);
if (isMain) {
  main().catch(error => {
    console.error(error?.message || 'Preview console startup failed.');
    process.exitCode = 1;
  });
}
