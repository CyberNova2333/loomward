# 代码地图

先沿[一次真实操作的阶段交接](walkthroughs/one-real-run.md)建立端到端概念，再按本页的目录与职责定位具体实现、测试及运维脚本。关键机制的原理说明拆分在三篇模块文档中，本页只提供目录对照与修改入口。

| 路径 | 职责 | 关键代码 | 与主流程的关系 |
| --- | --- | --- | --- |
| `components.manifest.json` | 平台组件分层与安装档位清单（`core` / `provider` / `extension`） | `components.manifest.json` | 驱动 `local-core`、`desktop`、`remote`、`full` 四档 profile 的 RPM 生成、扩展发现、守护装配与发行包构建 |
| `packages/` | LoomWard monorepo 核心包（共享契约、Cordis 4 微内核、中继、沙箱、宿主与单源统一控制台） | `packages/shared/`、`packages/kernel/`、`packages/{cloud-relay,sandbox,host,console}/` | 提供零宿主 RPM/插槽原语、Cordis 启动校验与真进程外扩展宿主（`extension-host.mjs`）、`PolicyTree` 与机械分层守卫（`pnpm run layering`），渐进承接原根目录模块 |
| `plugins/` | 严格进程外边界（`out-of-process`）的平台扩展插件 | `plugins/{antileak,decisions,mcp-hub,adapters}/` | 分别承接 `archive/claude-code-antileak-hooks`、`archive/agent-decisions-dashboard`、第三方 MCP 聚合与独立项目（CloudForge / ModelBridge）适配 |
| `cloud/` | 云端 OAuth 2.1、中继与活性判定 | `index.mjs`、`relay.mjs`、`auth-store.mjs` | 承载公网接入、代次授权与 WebSocket 信封派发，详见[云端网关与中继模块](modules/cloud-oauth-and-relay.md) |
| `local/` | 连接器、本机批准、防重放、宿主安全与沙箱文件策略 | `connector.mjs`、`approvals.mjs`、`sandbox.mjs`、`host-safety.mjs`、`host-secrets.mjs` | 把关二审、一次批准、账本登记、跨平台凭据与容器策略，详见[本地批准与防重放模块](modules/local-approval-and-replay.md)及[容器沙箱与文件策略模块](modules/container-sandbox-and-file-policy.md) |
| `container/` | 容器镜像与内部命令/文件执行入口 | `runner.mjs`、`file-worker.mjs`、`Dockerfile` | 降权为非特权开发用户（默认 `1000` 或按 Linux 宿主 UID/GID 映射）隔离执行命令或禁用命令的文件工具 |
| `scripts/` | 跨平台受保护安装、凭据托管、生命周期守护与公网验收 | `host-cli.mjs`、`Install-Hardened.ps1`、`Secrets.ps1`、`Manage.ps1`、`acceptance-v2.mjs` | 管理私有状态目录、固定 Node 校验、轮换和显式验收 |
| `test/` | 本地批准、文件安全、POSIX/Windows 宿主安全与沙箱故障回归 | `connector.test.mjs`、`posix-host.test.mjs`、`sandbox-recovery.test.mjs`、`file-hardening.test.mjs` | 覆盖连接器、预算、Unicode、POSIX/Windows 权限与清理故障逻辑 |

## `packages/`

| 重要代码 | 功能 | 关键符号 | 调用方 / 使用方 |
| --- | --- | --- | --- |
| [共享契约与原语](../packages/shared/src/index.mjs) | 零宿主、零运行时依赖的契约校验（含 `registers`/`writes` 写边）、组件清单闭包校验（`components-manifest.mjs`：`OFFICIAL_PROFILES` 等四档 profile）、内置工具协议与作用域单一事实源（`tool-protocol.mjs`）、官方扩展工具风险分级与作用域（`official-tool-scopes.mjs`，覆盖 `mcp__decisions__*` 与 `mcp__cloudforge__*`）、守卫错误与审计脱敏码（`guard-types.mjs`）、统一纯算法 SSRF 防线（`network-policy.mjs`）、扩展命名空间密钥契约（`plugin-secrets.mjs`）、声明式面板契约（`panel-schema.mjs`）、独立内容审查协议（`content-guard.mjs` v1/v2）、RPM JCS+SHA-256、60 秒 `BootRun` 回滚与插槽原语 | `validateContractDecl` / `validateComponentsManifest` / `resolveProfileClosure` / `OFFICIAL_PROFILES` / `BUILTIN_TOOL_SCOPES` / `APPROVAL_EXEMPT_TOOLS` / `officialToolScopes` / `classifyCloudForgeToolRisk` / `createFrozenRpm` / `withDeadline` / `ImplSlot` / `MechanismSlot` / `VAULT_SLOT` / `PLUGIN_SECRETS_SLOT` / `assertSafeEndpointUrl` / `validateConsolePanelDecl` / `validateContentInspectVerdict` / `applyOutputRedaction` | `@loomward/kernel` 与全部根包/插件（不再由 `local/` 反向导入 `cloud-relay`）；[共享原语测试](../packages/shared/test/shared.test.mjs) |
| [Cordis 微内核与守卫](../packages/kernel/src/index.mjs) | 基于 Cordis 4 的 8 大标准插槽（含闭锁 `vault:backend@1` 与不可替换流式槽 `tool:stream@1`）、`KernelGuard` AOP 拦截（含不可伪造 caller `unitId` 绑定 `plugin:secrets@1` 与屏蔽 `PLUGIN_SECRET_BINDER`）及单飞异步提权（`guard.mjs`）、无状态规则管线（`rules.mjs`）、`PolicyTree`（`policy-tree.mjs`）、按清单构造/核验的 RPM（`rpm-builder.mjs`，不再固定绑定 4 个根插件）以及真进程外扩展宿主与工作器（`extension-host.mjs` / `extension-worker.mjs`，4 MiB NDJSON IPC + 异步密钥代理 RPC） | `createLoomWardKernel` / `PLATFORM_SLOTS` / `KernelGuard` / `evaluateGuard` / `buildWorkspaceRpm` / `verifyWorkspaceRpm` / `spawnExtensionWorker` / `buildExtensionWorkerEnv` | `@loomward/host` 守护入口；[内核测试](../packages/kernel/test/kernel.test.mjs)与[机械分层守卫](../packages/kernel/test/layering.test.mjs) |
| [云端中继协议根包](../packages/cloud-relay/src/index.mjs) | 提供与 `cloud/security.mjs`、`cloud/liveness.mjs` 对齐的规范协议上限（含流式帧配额 `MAX_STREAM_CHUNKS`/`MAX_STREAM_TOTAL_BYTES`）、OAuth 作用域、心跳窗口与桥接 URL 校验 | `assertValidBridgeOrigin` / `buildBridgeWebSocketUrl` / `BUILTIN_TOOL_SCOPES` / `MAX_STREAM_CHUNKS` / `STREAM_FRAME_TYPES` | Cordis `relay:cloud-worker` 服务与中继入口 |
| [沙箱运行器根包](../packages/sandbox/src/index.mjs) | 将自包含 `local/sandbox.mjs` 适配为 `tool:provider@1` 的内置 `sandbox-docker` 实现并托管容器关闭清理 | `createSandboxToolProvider` / `BUILTIN_SANDBOX_TOOLS` | Cordis `tool:provider@1` 与 `sandbox:docker` 服务 |
| [宿主核心与调度流水线](../packages/host/src/index.mjs) | 提供闭锁凭据后端（`vault.mjs`）、按扩展 `unitId` 分仓并接入 OS 密钥环后端的密钥库（`plugin-secrets.mjs`，支持 DPAPI / macOS 锁定 Keychain fail-closed / Secret Service / `0600` 文件，提供 `plugin:secrets@1` 与 `host:plugin-secrets-admin`）、统一安全调度与原生流式流水线（`pipeline.mjs`：`policy:rule@1` → `tool:invoke@1@before` → 精确本机批准先删后记 24h 账本 → 专用 `stop_command` 通道 → `tool:provider@1` / `tool:stream@1` 分块暂留/中止 → `tool:invoke@1@after`）、远程 WSS/本地直连双入口（`ingress-relay.mjs` / `ingress-local.mjs`，含 `handleStreamRequest`/`dispatchRpcStream`）与清单驱动守护装配（`daemon.mjs`，默认 `out-of-process` 子进程挂载含 `decisions`/`adapters`，强制检查器异常退出即闭锁） | `createHostVaultBackend` / `createPluginSecretsStore` / `createToolDispatchPipeline` / `createCloudflareRelayIngress` / `createLocalMcpIngress` / `startLoomWardDaemon` | Cordis `host:dispatch` / `gateway:ingress@1` 与[调度守护集成测试](../packages/host/test/pipeline-and-daemon.test.mjs) |
| [单源统一回环控制台](../packages/console/src/index.mjs) | 统一回环安全控制台（`unified-server.mjs`，默认 `127.0.0.1:18797`，在单一严格同源 CSP 与标签页令牌隔离会话下承接 PassKey/强密码、两步逐参审批、能力总开关与快速姿态预设、Agent 安全围栏 `/api/fencing/*` 及第三方 MCP 管理 `/api/mcp-servers/*`、只写插件密钥托管，并提供 SSE 实时流、APIFox 双栏接口工作台（MCP 工具 + 控制台 HTTP API + 单工具启停 + 在线参数调试）及纯 JSON 声明式 `console:panel@1` 宿主），配套单源会话代理（`session-broker.mjs`）、进程内/私有 `0600` `control.sock` 控制通道（`control-channel.mjs`）及零 CDN 离线构建前端（`web/console/` → `dist/`） | `startUnifiedConsole` / `createConsoleSessionBroker` / `createControlChannel` / `connectControlSocket` / `createConsolePanelCollector` | Cordis `console:loopback`、`console:panel@1`、`local/antileak-config.mjs` 与[单源控制台测试](../packages/console/test/unified-console.test.mjs) |

### 公开控制台构建

`packages/console/web/preview/` 只用于公开静态演示：`client.mjs` 返回固定原创数据并拒绝未知或写请求，`entry.mjs` 调整提示条布局，`style.css` 复用真实控制台样式。`scripts/build-public-preview.mjs` 只替换该构建的传输模块，检查打包输入白名单、网络运输排除、许可与源码回执；生产构建仍使用 `packages/console/web/shared/client.mjs`。验证入口为 `test/public-preview.test.mjs` 与 `scripts/verify-public-preview.mjs`，发布入口为 `.github/workflows/public-preview.yml`。具体流程见[公开预览说明](modules/public-preview.md)。

## `plugins/`

| 重要代码 | 功能 | 关键符号 | 调用方 / 使用方 |
| --- | --- | --- | --- |
| [防泄漏护栏插件](../plugins/antileak/src/index.mjs) | 承接 `archive/claude-code-antileak-hooks` 离线策略引擎（`plugins/antileak/engine/{check,doctor,refresh-private,resolve-private,private_source_tls}.py`、`plugins/antileak/engine/policy.json`），以无 shell 离线子进程（零宿主凭据、禁 `--net`）将 R1–R7 校验经 `ContentInspect v1` 接入 `tool:invoke@1@before`（`order: 10`，缓存缺失/过期 fail-closed 阻断于审批与外部审核前），并注册只读 `console:panel@1` 缓存健康面板 | `createAntileakEngineRunner` / `extractInspectableText` / `apply` | Cordis `mountExtensionUnit`、`tool:invoke@1`、`console:panel@1` 与[防泄漏插件测试](../plugins/antileak/test/antileak.test.mjs) |
| [人机决策台账插件](../plugins/decisions/src/index.mjs) | 承接 `archive/agent-decisions-dashboard` 纯标准库 Python + SQLite 回环台账服务（`service/core/*.py`），仅允许回环接入或托管子进程，向 `tool:provider@1` 暴露 `mcp__decisions__{export_context,check_consistency,record}`（含 CAS `expected_version` 乐观锁与 `request_id` 幂等，写入强制经本机审批），并注册只读 `console:panel@1` 台账面板 | `createDecisionsServiceClient` / `createDecisionsToolProvider` / `DECISIONS_TOOLS` / `apply` | Cordis `mountExtensionUnit`、`tool:provider@1`、`console:panel@1` 与[决策台账插件测试](../plugins/decisions/test/decisions.test.mjs) |
| [第三方 MCP 聚合插件](../plugins/mcp-hub/src/index.mjs) | 以进程外扩展身份声明 `tool:provider@1` 注册写边，封装 `local/mcp-client.mjs` 为标准工具提供者并在卸载时清理子进程与 HTTP 会话 | `createMcpHubToolProvider` / `createMcpHubDescriptor` | Cordis `mountExtensionUnit` 与 `tool:provider@1` 插槽 |
| [外部独立项目适配](../plugins/adapters/src/index.mjs) | 严格 `out-of-process` 对接独立维护的 `CloudForge`（RFC 9728/8414 OAuth 2.1 + PKCE 发现、`/.well-known/cloudforge` 只读探针、JSON/SSE Streamable HTTP `/mcp` 聚合为 `mcp__cloudforge__*` 且写/审核工具强制经本机审批）与 `ModelBridge`（`/api/auth/status`、`/api/usage/summary`、可选 `/v1/models` 只读观测，遵守四态密钥隔离与 12s 超时上限），并经共享网络守卫（`network.mjs`）阻断非 HTTPS/元地址/私网/回环 SSRF 与重定向降级，注册双只读 `console:panel@1` 面板 | `STANDALONE_INTEGRATIONS` / `assertSafeIntegrationOrigin` / `generatePkcePair` / `createCloudForgeClient` / `createCloudForgeToolProvider` / `createModelBridgeClient` / `apply` | Cordis `mountExtensionUnit`、`tool:provider@1`、`console:panel@1` 与[外部适配测试](../plugins/adapters/test/adapters.test.mjs) |

## `cloud/`

| 重要代码 | 功能 | 关键符号 | 调用方 / 使用方 |
| --- | --- | --- | --- |
| [云端入口](../cloud/index.mjs) | 路由 OAuth、`/mcp`、`/bridge` 与 `/healthz`，实现所有者密码登录 | `AuthCoordinator` / `route` / `authorize` | Worker 请求；[云端集成测试](../cloud/integration.test.mjs) |
| [中继对象](../cloud/relay.mjs) | 独占单连接器 WebSocket、派发信封、隔离停止通道并执行限流 | `BridgeRelay` | 云端入口；[传输与重连测试](../cloud/transport.test.mjs) |
| [限流持久化对象](../cloud/rate-limiter.mjs) | 独立 Durable Object 执行 IP 速率限制；缺失 `RATE_LIMITER` 绑定时 fail-closed 返回 HTTP `503` | `RateLimiter` | 云端入口与 `BridgeRelay`；[集成测试](../cloud/integration.test.mjs) |
| [状态存储与事务](../cloud/auth-store.mjs) | 以 SQLite 保存 OAuth 状态、跟踪刷新令牌家族并协调并发通道 | `AuthStore` / `AuthTransactions` / `AuthQueue` | 云端入口与 `auth-transactions.mjs`、`auth-queue.mjs`；[事务并发测试](../cloud/auth-transactions.test.mjs) |
| [协议校验与活性](../cloud/security.mjs) | 校验 RPC 上限、CORS 来源、CSP 头、密码哈希与心跳窗口 | `validateRpc` / `verifyOwnerPassword` / `connectionLiveness` | 云端入口与 `liveness.mjs`；[安全边界测试](../cloud/security.test.mjs) |

## `local/`

| 重要代码 | 功能 | 关键符号 | 调用方 / 使用方 |
| --- | --- | --- | --- |
| [连接器主流程](../local/connector.mjs) | 从本机凭据后端读取桥接令牌，按冻结 RPM 校验安装完整性并启动 Cordis 宿主守护进程（已移除旧版 `BridgeConnector`） | `defaultStateDirectory` / `loadSecrets` / `proxyCandidates` | `Manage.ps1` 与 `host-cli.mjs`；[连接器测试](../test/connector.test.mjs)、[密钥子进程测试](../test/secret-process.test.mjs)与[POSIX 宿主测试](../test/posix-host.test.mjs) |
| [POSIX 宿主安全](../local/host-safety.mjs) | 检查 Linux/macOS 私有状态 `0700` 权限、祖先链写保护、硬链接、固定 Node 与防 PID 复用进程标识 | `assertPrivateState` / `assertPinnedNode` / `findOwnedProcess` / `clearNodeOverrides` | `host-cli.mjs` 与 `host-secrets.mjs`；[POSIX 宿主测试](../test/posix-host.test.mjs) |
| [POSIX 凭据管理](../local/host-secrets.mjs) | 在 macOS Keychain、Linux Secret Service 与 `0600` 私有文件间执行创建、导出、上传与两步轮换 | `createSecrets` / `exportSecretsSync` / `rotateSecretsSync` | `connector.mjs` 与 `host-cli.mjs`；[POSIX 宿主测试](../test/posix-host.test.mjs) |
| [POSIX Node 工具链](../local/node-toolchains.mjs) | 按 `linux`/`darwin` (`x64`/`arm64`) 校验官方 Node `24.22.1` SHA-256 与签名并安装到私有目录 | `ensurePinnedNodeRuntime` / `getDistribution` | `host-cli.mjs`；[POSIX 宿主测试](../test/posix-host.test.mjs) |
| [请求策略](../local/request-policy.mjs) | 信封过期与深度预算校验、引用 `@loomward/shared` 的 `BUILTIN_TOOL_SCOPES` 14 项内置工具白名单（Docker 10 项 + 原生模式 4 项 `list_processes`/`service_status`/`start_service`/`stop_service`）、已登记第三方 MCP 命名空间工具校验（`mcp__<serverId>__<tool>`）及参数规范化摘要 | `validateRequestEnvelope` / `approvalSubject` / `APPROVAL_EXEMPT_TOOLS` / `getToolScopes` / `isValidExternalToolName` | 宿主管线、控制台与批准模块；[连接器测试](../test/connector.test.mjs)、[第三方 MCP 测试](../test/external-mcp.test.mjs) |
| [实时能力开关](../local/capabilities.mjs) | 管理 `capabilities.json`（`0600` 损坏闭锁、强制位于工作区外）并实时开关文件读、文件写、容器命令及单工具 `tools` 覆写 | `assertConfigOutsideWorkspace` / `readCapabilitiesSync` / `writeCapabilitiesSync` / `isToolEnabled` | 宿主管线、沙箱与单源控制台；[能力与界面测试](../test/capabilities-webui.test.mjs) |
| [防泄漏围栏策略助手](../local/antileak-config.mjs) | 安全读写 `<stateDir>/antileak/policy.json`（`0600` + `O_NOFOLLOW`），仅统计不透传 `private-repos.json` 健康状态与计数，验证 Python `re.compile` 语法并调用离线 `check.py content`、`antileak-network.mjs` / `refresh-private.py` 与 `doctor.py` | `readAntileakConfigSync` / `writeAntileakConfigSync` / `readAntileakCacheHealthSync` / `runAntileakDryRun` / `runAntileakDoctor` / `runAntileakRefresh` | `packages/console`（`/api/fencing/*`）与[单源控制台测试](../packages/console/test/unified-console.test.mjs) |
| [防泄漏纯 Node 网络刷新](../local/antileak-network.mjs) | 使用受保护 Node 与 TLS 1.3 `X25519MLKEM768` 拉取 GitHub/CNB 私有仓库缓存、校验公网 IP 反 SSRF 与 10 页截断 fail-closed | `refreshPrivateCacheNode` / `resolvePrivateReposNode` / `fetchTrustedJson` / `AntileakTlsPolicyError` | `local/antileak-config.mjs`、`plugins/antileak` 与[围栏配置测试](../test/antileak-config.test.mjs) |
| [WebUI 认证与 WebAuthn](../local/webui-auth.mjs) | 管理工作区外 `webui-auth.json`（`0600`），检测宿主与浏览器 PassKey 支持，提供 PassKey 多密钥删改、强密码重置与可选回退（含 [webauthn.mjs](../local/webauthn.mjs)） | `detectHostPasskeySupport` / `validateStrongPassword` / `enrollPasskeySync` / `deletePasskeySync` / `switchToStrongPasswordSync` / `verifyRegistrationResponse` / `verifyAuthenticationResponse` | `packages/console`、`host-status.mjs` 与 `host-cli.mjs`；[能力与界面测试](../test/capabilities-webui.test.mjs) |
| [宿主状态与服务快照](../local/host-status.mjs) | 从已移除的旧版 WebUI 抽离回环主机判定、脱敏状态快照收集及 `systemd --user` 服务控制接口；Web 控制台界面统一由 [server.mjs](../packages/console/src/server.mjs) 提供 | `isLoopbackHost` / `collectStatusSnapshot` / `defaultServiceController` | `packages/console` 与 `host-cli.mjs`；[能力与界面测试](../test/capabilities-webui.test.mjs)、[第三方 MCP 测试](../test/external-mcp.test.mjs) |
| [第三方 MCP 注册表与客户端](../local/mcp-registry.mjs) | 管理工作区外 `0600` 的 `mcp-servers.json`（只写密钥不回显、改命令/参数/工作目录/源地址防密钥沿用、禁止自循环与私网/保留 IP SSRF、支持标准 `mcpServers` JSON 原子导入）及在容器沙盒外运行的零依赖 `stdio` / `Streamable HTTP` 聚合客户端（[mcp-client.mjs](../local/mcp-client.mjs)，含最小环境白名单、隔离临时 `cwd`、独立每会话 Agent 与 DNS 重绑定校验、流式 SSE） | `readMcpServersSync` / `upsertMcpServerSync` / `upsertMcpServersSync` / `parseStandardMcpJson` / `probeMcpServer` / `createExternalMcpHub` | 宿主管线、`packages/console` 与 `host-cli.mjs`；[第三方 MCP 测试](../test/external-mcp.test.mjs) |
| [批准与预算存储](../local/approvals.mjs) | 管理 5 分钟待批队列、按紧凑 UTF-8 字节上限原子发布并清理孤儿临时文件 | `LocalApprovals` / `atomicJson` / `validRequest` | 连接器与 `approval-store.mjs`；[批准预算测试](../test/approval-budget.test.mjs) |
| [本机批准 CLI](../local/approval-cli.mjs) | 控制字符与 bidi 字符转义展示参数，校验口令并写入一次性批准标记 | `safeText` / `approveRequest` | 受保护的 `Approve.ps1`、`~/.agentdock-bridge/approve` 与 `packages/console`；[连接器测试](../test/connector.test.mjs)、[能力与界面测试](../test/capabilities-webui.test.mjs) |
| [三类防重放账本](../local/receipts.mjs) | 提供 24 小时持久请求账本与控制/停止内存防重放限额 | `RequestReceipts` / `TransientReceipts` / `StopReceipts` | 宿主管线与连接器；[控制账本测试](../test/control-receipts.test.mjs) |
| [发布完整性与后量子验签](../local/release-integrity.mjs) | 提供仅限后量子签名算法（`ml-dsa-65`/`ml-dsa-87`/`slh-dsa-sha2-128f`/`slh-dsa-shake-128f`）的规范 JSON 签名/验签与受保护安装全文件哈希核对 | `ALLOWED_PQ_SIGN_ALGORITHMS` / `signCanonicalPq` / `verifyCanonicalPq` / `verifyInstalledReleaseSync` | `connector.mjs`、`build-release-bundle.mjs`、`install.sh`/`install.ps1` 与[POSIX 宿主测试](../test/posix-host.test.mjs) |
| [沙箱运行接线](../local/sandbox.mjs) | 管理单工作区隔离容器参数、租约心跳、归属检查与清理故障关闭状态 | `createSandboxRuntime` | 连接器；[故障恢复测试](../test/sandbox-recovery.test.mjs)与[真实 Docker 回归](../test/sandbox.test.mjs) |
| [工具协议与文件策略](../local/tools.mjs) | 定义 7 项文件工具和 3 项命令工具，结合逐级 `lstat`、版本检查和原子替换 | `TOOL_DEFINITIONS` / `createToolRuntime` / `createFilePolicy` | 容器文件入口与 `file-safety.mjs`；[工具回归](../test/tools.test.mjs)与[文件加固测试](../test/file-hardening.test.mjs) |
| [Windows 替换与 Docker 查询](../local/windows-acl.mjs) | 拒绝覆盖含自定义显式 NTFS ACL 的文件，仅对只读初始探针提供单次超时重试 | `createWindowsReplacementGuard` / `queryDockerState` | 沙箱与 `docker-query.mjs`；[ACL 测试](../test/windows-acl.test.mjs)与[查询测试](../test/docker-query.test.mjs) |
| [规范 JSON 与摘要](../local/canonical.mjs) | 计算请求与批准摘要的规范 JSON 序列化及 SHA-256，限制嵌套深度（`MAX_CANONICAL_DEPTH = 64`）、支持 `.toJSON()` 与稀疏数组并拒绝 `undefined` | `canonical` / `digest` | `request-policy.mjs`、`sandbox.mjs` 与 `native-runtime.mjs`；[工具回归](../test/tools.test.mjs) |
| [宿主原生运行时](../local/native-runtime.mjs) | 可选原生模式下直接以宿主身份挂载 1–32 个非敏感工作区目录，整合 6 项文件工具与原生进程/服务工具（禁用容器命令） | `buildNativeTools` / `createNativeRuntime` | `packages/host/src/daemon.mjs` 与[宿主原生服务](../local/native-services.mjs)；[原生测试](../test/native-file-metadata.test.mjs) |
| [宿主原生进程与服务](../local/native-services.mjs) | 枚举最多 128 个本机进程并管理最多 64 个已登记系统服务（`list_processes`/`service_status`/`start_service`/`stop_service`） | `normalizeNativeServices` / `nativeServiceTools` / `createNativeServiceHandler` | `native-runtime.mjs`；[原生服务测试](../test/native-services.test.mjs) |
| [POSIX 原子替换与元数据守卫](../local/posix-replacement.mjs) | 在 Linux/macOS 调用独立只读 Python 校验扩展属性与文件系统标志，拒绝对非常规属性文件的替换与删除 | `canReplaceNativeFile` / `canDeleteNativeFile` | `file-safety.mjs` 与 `tools.mjs`；[文件加固测试](../test/file-hardening.test.mjs) |
| [宿主健康端点探测](../local/public-health.mjs) | 使用受保护 Node 与统一 `X25519MLKEM768` 出站 TLS（支持代理）探测网关 `/healthz` | `fetchHealth` | `scripts/host-cli.mjs` 与 `status` 命令 |

## `container/`

| 重要代码 | 功能 | 关键符号 | 调用方 / 使用方 |
| --- | --- | --- | --- |
| [容器监督与文件入口](../container/runner.mjs) | 监控 20 秒宿主租约、降权为非特权开发用户（默认 `1000` 或按 Linux 非 root 宿主 UID/GID 映射）启动 Bash 或禁用命令的文件工作器（[file-worker.mjs](../container/file-worker.mjs)） | `runner.mjs`（`parseChildId`） / `file-worker.mjs`（`readJsonInput`） | `local/sandbox.mjs` 与 `container/file-worker.mjs`；[容器输入测试](../test/container-input.test.mjs) |
| [容器构建清单](../container/Dockerfile) | 固定 `node:24-trixie-slim` 摘要与开发工具链并设置只读 `/opt/bridge` | `ENTRYPOINT` | 维护者构建本地开发镜像前导输入 |

## `scripts/`

| 重要代码 | 功能 | 关键符号 | 调用方 / 使用方 |
| --- | --- | --- | --- |
| [POSIX 统一宿主管理](../scripts/host-cli.mjs) | 在 Linux 与 macOS 执行 `setup`/`install`/`start`/`stop`/`status`/`webui`/`webui-auth`/`service`/`approve`/`password`/`rotate-secrets`，支持 `--profile` 与预打包依赖复制（无须现场运行 `pnpm`）、按清单生成冻结 `rpm.json` 并生成 `0700` 包装器 | `setupHost` / `installHardened` / `runSupervisor` / `runWebUi` / `manageWebUiAuth` / `manageSystemdUserServices` | `~/.agentdock-bridge/{start,stop,status,run-service,webui,webui-auth,service,approve,password}`、user systemd 单元与[POSIX 宿主测试](../test/posix-host.test.mjs) |
| [初始化与受保护安装](../scripts/Install-Hardened.ps1) | Windows 初始化配置与凭据、校验并安装私有固定 Node，支持 `-Profile` 与 `-UseBundledDependencies`，按清单调用跨平台 [RPM 生成器](../scripts/generate-rpm.mjs) 写入冻结 `rpm.json` 并将 `rpmManifestHash` 记入 `installation.json`、生成含 `WebUI.cmd` 的 `.cmd` 入口及 `Assert-InstalledReleaseIntegrity` | `Setup.ps1` / `Install-NodeRuntime.ps1` / `Install-Hardened.ps1` / `buildReleaseRpm` | Windows 维护者显式安装与 `host-cli.mjs` 共享调用；[管理安全测试](../test/management-safety.test.mjs) |
| [后量子签名发行包构建器](../scripts/build-release-bundle.mjs) | 按 `components.manifest.json` 档位裁切最小工作区包与零符号链接 `node_modules` 闭包（省略未选包及 Cloudflare 依赖），支持生成与验证 PQ 签名发行归档 | `generatePqSigningKeyPair` / `buildReleaseBundle` / `verifyReleaseBundle` | `pnpm run bundle`、一键安装器与[可组合性测试](../test/architecture-composability.test.mjs) |
| [跨平台一键安装器](../scripts/install.sh) | POSIX（[install.sh](../scripts/install.sh)，兼容 macOS Bash 3.2）与 Windows（[install.ps1](../scripts/install.ps1)）最终用户安装入口，强制 HTTPS + TLS 1.3 `X25519MLKEM768`、PQ 验签、安全解压与 `--dry-run`/`-DryRun` | `install.sh` / `install.ps1` | 最终用户产品化交付与[可组合性测试](../test/architecture-composability.test.mjs) |
| [状态守护与进程管理](../scripts/Manage.ps1) | 检查完整祖先路径与所有者 ACL、生成防 PID 复用的托管进程并响应停机标记 | `Assert-PrivateState` / `Assert-PinnedNode` / `OwnedProcess` | 根目录与状态目录下的 `.cmd` 入口、`State-Safety.ps1`、`Approve.ps1` |
| [凭据加密与轮换](../scripts/Secrets.ps1) | 通过 Windows DPAPI 生成、导出、弹窗展示、上传与双步安全轮换本地与云端密钥 | `Secrets.ps1` / `Rotate-Secrets.ps1` | Windows 连接器启动、`ShowPassword.cmd` 与运维轮换；[凭据子进程测试](../test/secret-process.test.mjs) |
| [公网与生命周期验收](../scripts/acceptance-v2.mjs) | 验证 OAuth/容器/刷新/停止重启及录制部署元数据（仅显式命令行执行） | `acceptance-v2.mjs` / `verify-lifecycle.mjs` | 维护者发布与变更核验，历史结果见[修复与验证快照](../SECURITY-FIXES.md) |
| [本地免初始化预览启动器](../scripts/preview-console.mjs) | 在当前用户主目录创建独立临时目录并启动回环控制台（`pnpm run preview`，显式启用 `previewAutoSession: true`，保留同源/CSRF/标签页令牌保护且永不绕过已初始化正式凭据） | `parsePreviewArgs` / `previewAutoSession` | 打开预览后，可从系统概览进入审批、审计与权限设置。窄屏使用顶栏菜单切换页面。[单源控制台测试](../packages/console/test/unified-console.test.mjs) |
| [Cloudflare REST API 助手](../scripts/cloudflare-api.mjs) | 读取 Wrangler 登录态并强制使用 `OUTBOUND_TLS_OPTIONS`（支持 HTTPS 代理与 `EnvHttpProxyAgent`）调用 Cloudflare API | `configuredWorkerName` / `cloudflare` | Worker 部署与 `record-deployment.mjs`；[POSIX 宿主测试](../test/posix-host.test.mjs) |
| [Windows 安全 Node 下载器](../scripts/Download-NodeArchive.ps1) | 仅用强制 HTTPS 与支持 `OpenSSL >= 3.5`（`X25519MLKEM768`）的受信任 `curl` 下载 Node 归档并校验 CA 与代理限制 | `$Uri` / `-Proxy` / `-BootstrapCurl` | `Install-NodeRuntime.ps1` 与 `Install-Hardened.ps1` |
| [Windows 活动版本转发器](../scripts/Invoke-ActiveRelease.ps1) | 校验受保护状态与 `config.json` 活动发布目录后转发调用 `Manage.ps1` 或 `Approve.ps1` | `$StateDir` / `$Action` | 根目录与状态目录下的 `.cmd` 入口 |
| [POSIX 活动版本转发器](../scripts/launch-active.mjs) | 校验受保护状态、`config.json` 活动 `runtime-*` 目录与固定 Node 后通过 `process.execve` 启动 `host-cli.mjs` | `protectedExecutionMode` / `assertPinnedNode` | `~/.agentdock-bridge` POSIX 包装器 |
| [Windows 路径私有性校验](../scripts/Test-PrivatePath.ps1) | 从活动发布外部按命令行参数独立调用 `Assert-PrivateAccess` 验证路径私有性 | `Assert-PrivateAccess` | Windows 安装与状态校验；[管理安全测试](../test/management-safety.test.mjs) |

## `test/`

| 重要代码 | 功能 | 关键符号 | 调用方 / 使用方 |
| --- | --- | --- | --- |
| [核心安全与策略回归](../test/connector.test.mjs) | 覆盖批准/账本顺序、记录字节上限、异常 Unicode、符号链接、Windows ACL 与凭据子进程隔离 | `connector.test.mjs` / `approval-budget.test.mjs` / `unicode-policy.test.mjs` | `pnpm test` 主体套件（Windows 专属测试按平台跳过） |
| [POSIX 宿主与跨平台沙箱回归](../test/posix-host.test.mjs) | 覆盖 POSIX `0700` 状态与祖先链、防 PID 复用、`posix-file` 两步轮换、Linux 非 `1000` UID 映射、包装器启停、能力开关、本机 WebUI 安全约束与第三方 MCP 聚合/隔离回归 | `posix-host.test.mjs` / `audit-remediations.test.mjs` / `capabilities-webui.test.mjs` / `external-mcp.test.mjs` | `pnpm test`（Linux/macOS 运行，Windows 跳过） |
| [沙箱、可组合性与原生测试](../test/sandbox-recovery.test.mjs) | 覆盖清理失败退守与归属保留、控制/停止账本互不干扰、按档位组件裁剪与 PQ 发行包/一键安装器（`architecture-composability.test.mjs`）、原生文件元数据（`native-file-metadata.test.mjs`）及 Docker/管理安全 | `sandbox-recovery.test.mjs` / `architecture-composability.test.mjs` / `native-file-metadata.test.mjs` / `control-receipts.test.mjs` / `management-safety.test.mjs` | `pnpm test` 及显式开启 `AGENTDOCK_DOCKER_TEST` 后的 `sandbox.test.mjs` |

## 修改入口与验证

涉及客户端认证、CORS、OAuth 作用域或刷新家族时，先查看[云端网关、OAuth 2.1 与中继交接](modules/cloud-oauth-and-relay.md)与 `cloud/*.test.mjs`；修改批准字段、摘要结构或防重放语义时，需同步核对 `local/request-policy.mjs`、`LocalApprovals` 与 `RequestReceipts` 的顺序不变量。变动容器挂载参数、文件策略或清理故障逻辑前，先对照[容器沙箱与文件安全策略](modules/container-sandbox-and-file-policy.md)确认属主控制与工作区边界不会被绕过。

改动本地源码并不会自动更新已安装运行副本或已固定 Docker 镜像。核心专有名词与状态码释义集中在[术语表](glossary.md)。

## 覆盖范围

上述导航覆盖生产运行时、构建定义与配套测试，未将非运行时辅助目录纳入主链：独立文档站与本地开发配置位于根目录 `docs-site/`（含静态结构图）与 `wrangler.jsonc.example`；维护安全钩子脚本位于 `tools/repo_maintenance_guard.py`；本地审计报告与运行时凭据、快照材料留在被忽略的私有或本机目录中，不随代码或文档站发布。过往版本的公网验收与镜像核对结果请参照[修复与验证快照](../SECURITY-FIXES.md)。

证据状态：除特别标注外，本页基于当前源码已确认。
