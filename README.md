<p align="center">
  <img src="assets/loomward-brand.png" alt="LoomWard · 织盾" width="112" />
</p>

<h1 align="center">LoomWard · 织盾</h1>

<p align="center">
  <img src="assets/loomward-logo.svg" alt="LoomWard · 织盾 — Cordis 4 Local Agent Security Platform" width="460" />
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-AGPL--3.0--only-blue.svg" alt="License: AGPL-3.0-only" /></a>
  <a href="package.json"><img src="https://img.shields.io/badge/Node-%3E%3D24-339933.svg" alt="Node &gt;= 24" /></a>
  <a href="pnpm-workspace.yaml"><img src="https://img.shields.io/badge/Architecture-Cordis%204%20Monorepo-7c3aed.svg" alt="Architecture" /></a>
  <a href="wrangler.jsonc.example"><img src="https://img.shields.io/badge/Runtime-CF%20Worker%20%2B%20Win%20%2F%20macOS%20%2F%20Linux%20%2B%20Docker-0969da.svg" alt="Platform" /></a>
</p>

<p align="center">
  <strong>简体中文</strong> | <a href="README.en.md">English</a>
</p>

<p align="center">
  <a href="https://docs.cbnv.me/loomward/">在线文档站</a> · <a href="https://loomward.cbnv.me/">公开只读演示</a> · <a href="docs-site/index.md">文档站源码</a> · <a href="repo-docs/README.md">源码阅读指南</a>
</p>

面向单人开发者的综合本地 Agent 安全管控平台：以 **Cordis 4** 微内核、冻结根插件清单（RPM）与无状态 `PolicyTree` 为治理底座，结合 Cloudflare Workers OAuth 2.1 远程中继、跨平台（Windows / macOS / Linux）本机逐参人工审批、Docker 沙箱或多目录宿主原生模式、第三方 MCP 聚合接入、R1–R7 防泄漏护栏与人机协作决策台账。

## 公开只读控制台演示

打开 [LoomWard 在线演示](https://loomward.cbnv.me/) 可以浏览与本地版本同源的控制台布局、导航、审批参数示例、审计视图和 API 工作台。所有内容都是内置原创示例，没有连接设备、网关或 MCP；批准、执行、写入、服务管理和凭据输入均不可用。真实操作须使用本机受保护安装。

演示由 `main` 的公开预览工作流构建、浏览器验证并发布到 GitHub Pages。页面同时提供精确源码提交、许可证与 `demo-info.json` 回执；[公开预览维护说明](repo-docs/modules/public-preview.md) 记录本地验证命令和边界。文档独立发布到 [统一文档站](https://docs.cbnv.me/loomward/)，公开演示不会运行本机的 `pnpm preview` 守护入口。

## Monorepo 结构与归档分支

仓库已按领域拆分为 `packages/*`（核心根包）与 `plugins/*`（严格进程外边界扩展插件），既有 v2 桥接运行时（`cloud/`、`local/`、`container/`、`scripts/`、`test/`）在迁移期间完整保留并持续回归验证：

| 工作区包 / 分支 | 包名 / 角色 | 边界与来源说明 |
| --- | --- | --- |
| `packages/shared` | `@loomward/shared` | 零宿主、零运行时依赖的共享契约、声明式 `console:panel@1` 与低耦合 `ContentInspect v1/v2` 审查协议、RPM 摘要、60 秒 `BootRun` 回滚与单调安全插槽原语 |
| `packages/kernel` | `@loomward/kernel` | Cordis 4 微内核启动校验、`KernelGuard` AOP 守卫（闭锁 `vault:backend@1`、禁止 `tool:invoke@1@replace`）、`PolicyTree` 策略树与静态机械分层守卫（`pnpm run layering`） |
| `packages/cloud-relay` | `@loomward/cloud-relay` | Cloudflare Workers OAuth 2.1 + `BridgeRelay` 边缘中继根包（承接 `cloud/`） |
| `packages/sandbox` | `@loomward/sandbox` | 工作区执行后端，含只读 Linux Docker 沙箱、宿主目录文件工具与登记服务管理 |
| `packages/host` | `@loomward/host` | 跨平台受保护宿主运行时、凭据保管库、统一 `ToolDispatchPipeline`、审批状态机与 24h 防重放账本（承接 `local/` 与 `scripts/`） |
| `packages/console` | `@loomward/console` | 单源统一回环安全控制台（默认 `127.0.0.1:18797`：PassKey/强密码鉴权、两步逐参审批、能力总开关、只写插件密钥、安全围栏策略配置、SSE 实时观测、`0600` `control.sock` 与离线 `esbuild` 前端） |
| `plugins/antileak` | `@loomward/plugin-antileak` | 进程外 R1–R7 离线防泄漏护栏插件（整合自 `archive/claude-code-antileak-hooks`，`ContentInspect v1` 前置 fail-closed 阻断 + 只读健康面板） |
| `plugins/decisions` | `@loomward/plugin-decisions` | 进程外人机决策台账与上下文导出插件（整合自 `archive/agent-decisions-dashboard`，回环 Python+SQLite 服务、CAS 乐观锁与幂等写入） |
| `plugins/mcp-hub` | `@loomward/plugin-mcp-hub` | 进程外 `stdio` / `Streamable HTTP` 第三方 MCP 聚合器（承接 `local/mcp-*.mjs`） |
| `plugins/adapters` | `@loomward/plugin-adapters` | 外部独立项目接口适配（OAuth 2.1/Streamable HTTP MCP 对接 `CloudForge`，只读 12s 超时观测对接 `ModelBridge`，不动其源码本体） |

> **运行时边界、组件档位与安装校验说明**：`components.manifest.json` 划分 `core`、`provider` 与 `extension` 三层，提供 `local-core`、`desktop`、`remote`、`full` 四档 profile；受保护安装按所选 profile 生成并冻结 `rpm.json`（完整文件清单与哈希另存于 `installation.json`），并支持通过 `pnpm run bundle`（`scripts/build-release-bundle.mjs`）生成按档位裁切的离线发行包及后量子签名（`ml-dsa-*`/`slh-dsa-*`），由一键安装器 `scripts/install.sh` / `scripts/install.ps1`（HTTPS + TLS 1.3 `X25519MLKEM768`）验证安装；全部 `plugins/*` 均声明 `executionBoundary: "out-of-process"` 并经 `packages/kernel/src/extension-host.mjs` / `extension-worker.mjs` 在隔离 Node 子进程及 NDJSON IPC 中运行（强制检查器异常退出即闭锁），`plugins/decisions` 与 `plugins/adapters` 默认按清单发现装配而非强绑定固定根清单。

历史单仓完整提交树已双端保留在以下存档分支，随时可检出对照：
- `archive/agentdock-worker-remote`（本仓库原 v2 桥接完整快照）
- `archive/agent-decisions-dashboard`（原人机决策台账完整快照）
- `archive/claude-code-antileak-hooks`（原双层防泄漏护栏完整快照）

内置 LLM 语义审查、模型托管与专属注入告警已从 LoomWard 移出。保留独立的 ContentInspect v1/v2 协议、通用工具与流式安全钩子，以及 R1–R7 确定性防泄漏能力；不默认连接任何 LLM 审查服务。旧审查配置、密钥和告警数据库不会自动迁移或删除。

## 核心能力与执行链路

- **边缘 OAuth 2.1 与代次隔离**：云端拆分授权（`AuthCoordinator`）与设备长连接（`BridgeRelay`）双 SQLite Durable Objects，强制 PKCE `S256`、零脚本 CSP 同意书与刷新令牌家族撤销；修改所有者密码即自动切换代次、立即作废旧授权。
- **本机单次精确批准与防重放**：除只读环境、任务查询与停止工具外，敏感调用均按完整参数计算摘要并等待本机人工复核。Windows 使用 `Approve.cmd`，Linux 和 macOS 可使用 `approve` 或受保护的回环 WebUI；重试时先删除批准文件再写入 24 小时持久账本，避免重复副作用。
- **Linux 只读容器沙箱与文件守卫**：Docker 模式下，Bash 命令与文件工具均在丢弃多余权能、默认 `--network none` 的一次性容器中运行（Windows/macOS 映射 UID 1000，原生 Linux 按非 root 宿主 UID/GID 动态映射），逐级检查符号链接、多硬链接、非法 UTF-16 与 Windows 自定义 NTFS ACL。
- **清理故障安全退守**：一旦容器清理未能确认，连接器立即拒绝后续新任务，同时保留属主客户端对其他已有任务的查询与停止权限，不虚报安全退出。
- **受保护运行副本与固定工具链**：安装流程把本地运行时与配置隔离到 `~/.agentdock-bridge`（Windows 为 `%USERPROFILE%\.agentdock-bridge`），校验祖先路径权限、系统凭据保护（Windows DPAPI / macOS Keychain / Linux Secret Service 或 `0600` 文件）与固定 Node `24.22.1` SHA-256 摘要，并清除 Node 与动态链接器覆盖环境变量。

## 能做到什么程度与明确不能做什么

| 维度 | 能做到什么程度（已实现能力） | 明确不能做什么（非目标与硬限制） |
| --- | --- | --- |
| 云端鉴权与连接 | OAuth 2.1 + PKCE S256、零脚本 CSP 同意页、密码改代次批量作废、`WSS /bridge` 反向穿透、`POST /mcp` 按需启用 SSE 响应流 | **不支持**多租户共享（仅单一 `owner`）；SSE 流式响应仅在独占 `Accept: text/event-stream` 或同时携带 `X-LoomWard-Stream: 1` / `params._meta.loomwardStream: true` 时启用（含 `: keepalive` 心跳）；Cloudflare 与 AI 平台可见传输正文 |
| 本机人工批准 | 除 `computer_context`、`command_status` 和 `stop_command` 外，均须通过本机终端或 POSIX WebUI 核对完整请求并批准一次 | 5 分钟 pending 超时（上限 64 条）；`504` 超时后**不自动重放**未确认写入；无头 Linux 若无 Keyring 服务需使用 `0600` 凭据文件 |
| Docker 工具（默认） | 默认模式下提供 10 项内置 MCP 工具，运行于 `--read-only` / `--cap-drop ALL` / 非特权 UID / `--network none` 一次性容器 | `/mcp` 限入站 `1 MiB` / 回包 `2 MiB` / `110s`；写文件 `<= 1 MiB`；清理未确认即闭锁新任务 |
| 原生工具（可选） | `computer_context`、6 项文件工具与 4 项原生工具（`list_processes` / `service_status` / `start_service` / `stop_service`；共 14 项内置工具作用域） | 1–32 个工作区目录、最多 64 个已登记系统服务，以安装账户系统权限执行并沿用逐次本机批准 |

```mermaid
flowchart LR
  MCPClient["MCP 客户端 (POST /mcp)"] --> Worker["Cloudflare Worker (OAuth 2.1 + BridgeRelay)"]
  Worker --> Connector["本机连接器 (信封校验 + 队列)"]
  Connector --> Approve["本机终端或 POSIX WebUI 逐参数确认"]
  Approve --> Ledger["先消费批准 + 写入持久账本"]
  Ledger --> Native["宿主原生（指定目录与登记服务）"]
  Ledger --> Container["Linux 容器沙箱 (/workspace)"]
```

工具结果、错误码与心跳状态沿本地连接器主动建立的 `WSS /bridge` 长连接反向回传给云端中继，再作为 `/mcp` 的 HTTP 响应返回客户端；日常启停、状态探针与连接密码查看统一经受保护目录 `~/.agentdock-bridge` 下的入口执行（Windows 为 `{Start,Stop,Status,Password,Approve}.cmd`，根目录同名 `.cmd` 仅作转发；Linux/macOS 为 `{start,stop,status,password,approve}`）。

## 快速开始

需要维护多处插件配置或本机服务时，选择 [宿主原生模式](docs-site/docs/configuration.md#宿主原生模式)。它在 Windows、macOS 和 Linux 上直接访问指定目录、查看进程和启停登记服务，沿用本机逐次审批。

以下为 Docker 模式的单机生产接入路径（已登录 Cloudflare CLI 且本机 Docker 就绪；配置远端 MCP 客户端时填入 `https://<PUBLIC_ORIGIN>/mcp`）：

**Windows (PowerShell)**:

```powershell
pnpm install --frozen-lockfile && pnpm run check && pnpm test
Copy-Item wrangler.jsonc.example wrangler.jsonc   # 按实际域名修改 PUBLIC_ORIGIN
.\scripts\Setup.ps1 -Roots "<workspace-path>" -Origin "https://<your-bridge-domain>"
.\scripts\Secrets.ps1 -Action Upload
docker build -f container/Dockerfile -t loomward-dev:2026-10-28 .
.\scripts\Install-Hardened.ps1 -Workspace "<workspace-path>"
pnpm run deploy
& "$env:USERPROFILE\.agentdock-bridge\Start.cmd"
```

**Linux / macOS (Bash / Zsh)**:

```sh
pnpm install --frozen-lockfile && pnpm run check && pnpm test
cp wrangler.jsonc.example wrangler.jsonc          # 按实际域名修改 PUBLIC_ORIGIN
node scripts/host-cli.mjs setup --roots "<workspace-path>" --origin "https://<your-bridge-domain>"
node scripts/host-cli.mjs upload-secrets
docker build -f container/Dockerfile -t loomward-dev:2026-10-28 .
node scripts/host-cli.mjs install --workspace "<workspace-path>"
pnpm run deploy
~/.agentdock-bridge/start
```

Linux 与 macOS 的受保护安装还提供回环 WebUI。首次使用时在本机交互终端运行 `~/.agentdock-bridge/webui-auth init` 取得一次性初始化码。若控制台尚未运行，用 `~/.agentdock-bridge/webui` 启动，打开 `http://localhost:18797/` 完成认证，在「审批队列」页复核待批请求。

其他运行模式与平台差异入口：

| 部署 / 使用场景 | 适用环境与行为摘要 | 详细文档入口 |
| --- | --- | --- |
| 云端网关与本地开发调试 | Cloudflare Worker 配置、Secrets 上传与 `wrangler dev --ip 127.0.0.1 --port 8797` | [起步概览](docs-site/docs/index.md) · [配置矩阵](docs-site/docs/configuration.md) |
| 受保护宿主安装与密钥轮换 | `~/.agentdock-bridge`、固定 Node `24.22.1` SHA-256 校验、Keychain/DPAPI/Secret Service 与两步轮换 | [配置与宿主安装](docs-site/docs/configuration.md) |
| 容器镜像、网络出网与工具契约 | Docker 10 项与可选原生模式 4 项进程/服务工具（共 14 项内置作用域）、`network: "outbound"` 开关及 `file-worker` 无执行边界 | [接口与扩展契约](docs-site/docs/contracts.md) |
| 公网验收与停机生命周期探针 | 显式运行 `acceptance-v2.mjs` / `verify-lifecycle.mjs` 验证 OAuth 与健康探针 | [配置与验收操作](docs-site/docs/configuration.md) · [修复快照](SECURITY-FIXES.md) |
| 跨平台开发与回归验证 | 运行 `pnpm run check` 与 `pnpm test`（依赖 Windows DPAPI/ACL 或开启 Docker 的用例按环境条件跳过） | [源码阅读指南](repo-docs/README.md) · [常见边界与排错](docs-site/docs/faq.md) |

## 选型与边界 FAQ

- **为什么前端必须经由 Cloudflare Workers 而不是直接连接本地电脑？**

  远端 MCP 客户端要求公开且证书受信任的 HTTPS `/mcp` 与 OAuth 2.1 回调入口；Worker 充当边缘认证网关和反向 WebSocket 汇聚点，无需在家庭或办公路由器上开放任何入站端口。

- **是否支持多人共享或团队多租户使用？**

  不支持。网关所有授权令牌均映射单一宿主标识（`owner`）：Docker 模式挂载一个显式工作区，可选原生模式可为同一 `owner` 登记 1–32 个目录；多用户请各自独立部署 Worker 与本机连接器。

- **能否绕过 Cloudflare 或模型平台对数据的可见性？**

  不能。OAuth 凭证与 MCP 请求正文会经过 Cloudflare 边缘节点及调用方模型平台，本系统保护的是“未经批准不得触及本地环境”，而非端到端免信任密文传输。

- **使用 Docker 沙箱后，项目目录下的密钥是否安全？**

  容器对挂载工程具有读写权限以支持真实开发；已获批准的读操作或命令可访问工程内文件，且不可信文件内容中的提示词注入风险依然存在。

- **能否直接在 Linux 或 macOS 宿主机运行本地连接器？**

  支持。Windows 使用 `scripts/*.ps1`（DPAPI + NTFS ACL + PowerShell 5.1），Linux 与 macOS 使用 `scripts/host-cli.mjs`（配合 `local/host-safety.mjs`、`local/host-secrets.mjs` 与 `local/node-toolchains.mjs`）：macOS 默认将凭据存入登录 Keychain，Linux 桌面默认使用 Secret Service（`secret-tool`），无图形会话的 Linux 宿主可回退至 `0600` 权限私有凭据文件（`posix-file`），并均校验状态目录 `0700` 与祖先路径写保护。

## 文档与源码导航

| 读者目标 | 文档站入口 | 源码指南入口 |
| --- | --- | --- |
| 从零部署、配置参数与排查启动异常 | [起步与配置部署](docs-site/docs/index.md) · [排错 FAQ](docs-site/docs/faq.md) | [开发与运行边界说明](repo-docs/README.md) |
| 核对 OAuth 2.1、MCP 工具上限与批准契约 | [接口与扩展契约](docs-site/docs/contracts.md) · [API 与组件参考](docs-site/api-reference/index.md) | [云端网关](repo-docs/modules/cloud-oauth-and-relay.md) · [本地批准与账本](repo-docs/modules/local-approval-and-replay.md) · [容器与文件策略](repo-docs/modules/container-sandbox-and-file-policy.md) |
| 追踪一次请求流转、架构决策与源码改造入口 | [原理与源码导览](docs-site/docs/architecture.md) · [请求走查](docs-site/docs/walkthrough.md) | [一次真实操作走查](repo-docs/walkthroughs/one-real-run.md) · [代码地图](repo-docs/code-map.md) · [术语表](repo-docs/glossary.md) |
| 审计安全修复快照、漏洞披露与提交规范 | [架构决策与历史对照](docs-site/docs/architecture.md#安全决策与演进迁移) | [修复与验证快照](SECURITY-FIXES.md) · [源码证据审计](repo-docs/references/source-evidence.md) · [安全说明](SECURITY.md) |

## 许可与致谢

**文档的独立授权：** 由 CyberNova 原创并享有相应许可权、纳入官方文档站的文档内容，在保留原有效许可的同时，另行依据 [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) 授权，通过 [统一文档站](https://docs.cbnv.me/loomward/) 集中发布。此项非排他性授权不扩展至软件代码、第三方材料或单独授权资产，不撤销或限制既有许可；授权范围与贡献要求见 [ASSETS_LICENSES.md](ASSETS_LICENSES.md) 和 [CONTRIBUTING.md](CONTRIBUTING.md)。

本项目遵循 [GNU Affero General Public License v3.0](LICENSE)（`AGPL-3.0-only`）开源发布，仅作个人授权接入与工程研究之用；云端 OAuth 基础能力基于 `@cloudflare/workers-oauth-provider`，在线文档站采用 VitePress 构建，`repo-docs/` 源码指南随代码变更同步维护。提交贡献前请阅读[贡献指南](CONTRIBUTING.md)并遵守[安全策略](SECURITY.md)中的离线扫描与秘密隔离约定。

- **附加条款与资产规则**：本项目依据 GNU AGPLv3 第 7 条适用 [`LICENSE-ADDITIONAL_TERMS-zh-CN.md`](LICENSE-ADDITIONAL_TERMS-zh-CN.md)（英文参考译文：[`LICENSE-ADDITIONAL_TERMS-en.md`](LICENSE-ADDITIONAL_TERMS-en.md)，以简体中文完整版正文为准），对来源陈述、修改标识、禁止冒充、扩展模块有条件附加许可及项目标识边界作出补充说明；工程落地参考见 [`IMPLEMENTATION-GUIDE.zh-en.md`](IMPLEMENTATION-GUIDE.zh-en.md)，人员署名、AI 辅助工具、上游/第三方代码及独立美术字体与标识资产综合清单见 [`ASSETS_LICENSES.md`](ASSETS_LICENSES.md)。附加要求与第 9.5–9.6 款附加许可豁免均分别核实相应版权持有人有效授权，未取得该等授权的第三方或上游材料仍受其原有有效许可约束。
