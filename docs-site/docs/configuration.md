---
title: 配置矩阵与运维脚本
description: 完整列出 LoomWard · 织盾的 wrangler.jsonc、Worker Secrets、本地 config.json、环境变量以及 PowerShell 与测试脚本矩阵。
---

# 配置矩阵与运维脚本

LoomWard · 织盾将配置明确划分为**云端网关**与**本机受保护状态目录**（默认 `%USERPROFILE%\.agentdock-bridge`）两层。任何真实域名、加密凭据与历史部署记录都不应进入 Git 版本库。


## 宿主原生模式

要维护分散在多个目录的插件配置，或查看宿主进程，可以在受保护安装时选 `native`。先完成凭据初始化，升级时先停止连接器。把以下示例中的路径换成实际存在的专用目录，把服务名换成本机已注册的服务名。只需要文件和进程清单时可省略服务名。

```sh
node scripts/host-cli.mjs install --mode native --workspace "/srv/game" --extra-workspace "/etc/example-plugin" --service-name game-server
```

```powershell
.\scripts\Install-Hardened.ps1 -Mode native -Workspace 'D:\Games' -ExtraWorkspace 'E:\PluginConfig' -ServiceName 'GameServer'
```

`computer_context` 显示实际目录，读取、创建、编辑、删除和搜索沿用文件工具。相对路径从首个目录解析，其他目录使用绝对路径。最多登记 32 个目录。只选择本机受信任的目录，连接器按运行账户的系统权限访问它们；有权限并发替换目录的本机进程与连接器共享文件系统。文件工具继续检查链接、文件版本和 Windows 替换权限。

`list_processes` 返回 PID 和可执行文件名，可按名字筛选，用 `after_pid` 翻页。`service_status`、`start_service` 和 `stop_service` 操作安装时登记的服务，分别调用 Linux 的用户级 systemd、macOS 当前 GUI 用户的 launchd 或 Windows 服务管理器。服务启停需要 `computer:execute`、执行能力开关和逐次本机批准。回执中的 `requested` 表示系统收到了请求，实际状态可用 `service_status` 复核。普通进程可查询；要通过 LoomWard 管理其生命周期，请先将程序注册为系统服务。通用 Bash 工具属于 Docker 模式。

重新安装可以更换模式、目录或服务清单。同模式升级省略参数会沿用原配置；用 `--clear-services` 或 `-ClearServices` 清空登记服务。已经在控制台手动关闭的执行能力仍需在控制台打开。新安装默认选择 Docker。已有部署升级时应保留私有 Wrangler 配置里的 Worker 名称，它决定连接到哪一套 Durable Objects 和 secrets。

## 1. Cloudflare Worker 配置（`wrangler.jsonc`）

仓库内置脱敏模板 `wrangler.jsonc.example`。复制为 `wrangler.jsonc` 后，关键字段如下：

| 配置字段 | 源模板默认示例 | 作用与约束 |
| --- | --- | --- |
| `name` | `loomward` | 新部署的 Worker 名称。已有部署沿用私有配置中的名称。 |
| `main` | `cloud/index.mjs` | 云端入口模块（导出默认 `fetch` 与 `BridgeRelay`、`AuthCoordinator`） |
| `compatibility_date` / `compatibility_flags` | `2026-10-28` / `["nodejs_compat", "global_fetch_strictly_public"]` | 启用 Node 兼容 API 并限制公共出站 fetch 行为 |
| `preview_urls` | `false` | 关闭随机预览 URL，避免绕过 `PUBLIC_ORIGIN` 来源核对 |
| `vars.PUBLIC_ORIGIN` | `https://bridge.example.test` | 公开网关根地址（HTTPS）；同时约束主机头校验、CORS 与同意书 POST 同源检查 |
| `durable_objects.bindings` | `RELAY` (`BridgeRelay`), `AUTH` (`AuthCoordinator`) | 两个基于 SQLite 存储（迁移 `v1` / `v2`）的核心 Durable Objects |

### Worker Secrets（敏感凭据）

下列密钥通过 `.\scripts\Secrets.ps1 -Action Upload` 或 `.\scripts\Rotate-Secrets.ps1` 经 `wrangler secret bulk` 上传，严禁写入 `wrangler.jsonc` 的 `vars`：

| Secret 名称 | 生成方式与格式 | 行为影响 |
| --- | --- | --- |
| `BRIDGE_TOKEN` | 32 字节密码学随机 URL-safe Base64（不少于 32 字符） | `BridgeRelay` 使用恒定时间摘要比对 `/bridge` 的 `Bearer` 鉴权，并作为限流键盐值 |
| `OWNER_PASSWORD_HASH` | `pbkdf2-sha256$100000$<salt>$<hash>` | 用于 `/authorize` 登录校验；其 SHA-256 决定 `AUTH` DO 实例名 `owner-v2-<hash>`，更改后旧令牌即时全部作废 |

## 2. 本机受保护目录（`~/.agentdock-bridge` / `%USERPROFILE%\.agentdock-bridge`）

本机状态目录在 Windows 上由 `Setup.ps1` 与 `Install-Hardened.ps1` 维护（NTFS 显式 ACL 仅允许当前用户与 `SYSTEM` 访问）；在 Linux 与 macOS 上由 `scripts/host-cli.mjs` 维护（严格 `0700` 目录与 `0600` 文件权限，并校验全祖先路径写保护）：

### 目录结构与文件说明

- `secrets.dpapi`（Windows）或 `secrets.meta.json` + Keychain / Secret Service / `secrets.json`（POSIX）：保存 `bridgeToken`、`ownerPassword` 与 `ownerPasswordHash`。
- `config.json`：连接器运行时配置（详见下表）。
- `runtime-<timestamp>-<id>/`：隔离复制的 `local/`、`scripts/`、`package.json`、`pnpm-lock.yaml` 及只读生产依赖，源码目录修改不会静默影响运行副本。
- `installation.json`：安装清单，记录工作区、运行模式和运行副本的摘要。Docker 模式还记录固定镜像。
- `{Start,Stop,Status,Password,Approve}.cmd`（Windows）或 `{start,stop,status,password,approve}`（Linux / macOS，`0700` 包装器）：由安装器生成的受保护管理入口，启动前强制清除预加载/动态链接器覆盖变量。
- `approvals/` 与 `request-receipts/`：5 分钟 TTL 待批准队列文件（`.request.json` / `.approved.json`）与 24 小时防重放执行账本。
- `connector.log` / `connector-status.json` / `supervisor.json` / `connector-process.json` / `supervisor.sock`（POSIX）：轮转日志（上限 1 MiB）、在线状态、防 PID 复用记录与单实例控制锁。

### `config.json` 字段矩阵

| 字段路径 | 由谁写入 | 真实含义与约束 |
| --- | --- | --- |
| `origin` | `Setup.ps1 -Origin` / `host-cli.mjs setup --origin` | 对应云端 `PUBLIC_ORIGIN`；非回环测试地址必须为 `https://` 且无多余路径 |
| `executionMode` | 安装时的 `-Mode` / `--mode` | 新安装默认 `docker`，显式选择 `native` 可直接访问登记的宿主目录与服务。 |
| `roots` / `defaultCwd` | 安装时的 `-Workspace` / `--workspace` 及原生附加目录选项 | Docker 只接受一个工作区。原生模式接受 1 至 32 个目录，相对路径从默认目录解析。目录须与受保护状态及运行副本隔离。 |
| `nativeServices` | `-ServiceName` / `--service-name` | 原生模式登记的系统服务名称，最多 64 个。空列表时只提供文件工具、环境摘要和进程查询。 |
| `sourceRoot` | `Install-Hardened.ps1` / `host-cli.mjs install` | 指向受保护的 `runtime-*` 目录；`Manage.ps1` 与 `Approve.ps1`、`host-cli.mjs` 会拒绝从不匹配的目录启动 |
| `nodePath` / `nodeRoot` / `nodeSha256` | `Install-NodeRuntime.ps1` / `local/node-toolchains.mjs` | 固定指向 `~/.agentdock-toolchains` 下对应平台官方 Node `24.22.1` 二进制，每次启动与批准前复核 SHA-256 |
| `allowExec` | 受保护安装器 | 执行能力上限。Docker 模式下控制容器命令，原生模式下控制登记服务的启停。容器内 `file-worker.mjs` 始终固定为 `false`。 |
| `requireLocalApproval` | `true` | `Manage.ps1` 与 `host-cli.mjs` 启动强制校验必须为 `true` |
| `sandbox.enabled` | 受保护安装器 | Docker 模式为 `true`，显式原生安装为 `false`。仅将旧配置改为 `false` 不能启用原生模式。 |
| `sandbox.image` | `Install-Hardened.ps1 -Image` / `host-cli.mjs install --image` | 固定为完整 `sha256:<64位十六进制>` 镜像 ID；运行时传参 `--pull never` |
| `sandbox.dockerPath` / `sandbox.context` | `Install-Hardened.ps1` / `host-cli.mjs install` | 本机 `docker` 绝对路径（要求 `nlink === 1`）与上下文名（Win/macOS 默认 `desktop-linux`，Linux 默认 `default`） |
| `sandbox.allowOutbound` | 安装时默认 `true`（可用 `-AllowOutbound:$false` / `--allow-outbound false` 关闭） | 是否允许单次命令在获批参数 `network: "outbound"` 时切到 Docker `bridge` 网络 |

Windows x64 使用项目锁定的 pnpm 12。如安装返回 `0xC0000135`，请检查本机的 Visual C++ v14 x64 运行库，安装后用同一 Windows 用户重试。[微软运行库下载说明](https://learn.microsoft.com/cpp/windows/latest-supported-vc-redist)

## 3. 环境变量与开发/测试脚本

### 环境变量表

| 变量名 | 生效范围 | 用途与安全行为 |
| --- | --- | --- |
| `HTTPS_PROXY` / `HTTP_PROXY` | 本地连接器 `proxyCandidates` | 若与 Windows 注册表代理均配置，连接器会与直连一起按队列轮询重连 Cloudflare `/bridge` |
| `AGENTDOCK_DOCKER_TEST` | `test/sandbox.test.mjs` | 显式启用真实 Docker 集成回归（默认测试镜像也可由环境变量指定，未设置时跳过真实容器用例） |
| `AGENTDOCK_ACL_REQUEST` | 内部临时变量（`local/windows-acl.mjs`） | 宿主 ACL 只读核查子进程传入路径参数，不读取文件内容 |
| `AGENTDOCK_BRIDGE_TOKEN` | 启动时主动 `delete` | 连接器进程启动前强制清除，避免污染工作区子进程环境 |
| `NODE_OPTIONS`、`NODE_PATH`、`NODE_TLS_REJECT_UNAUTHORIZED`、`NODE_EXTRA_CA_CERTS` | `Clear-NodeOverrides` | 每次执行管理或批准脚本前显式清空，防止劫持 Node 模块加载与 TLS 校验 |

### npm / pnpm 与 PowerShell 脚本矩阵

| 命令或脚本 | 职责与默认参数说明 |
| --- | --- |
| `pnpm run dev` | 运行 `wrangler dev --ip 127.0.0.1 --port 8797`，用于本地回环调试 Worker（需自行准备本地 `.dev.vars`） |
| `pnpm run deploy` | 运行 `wrangler deploy` 把 `cloud/index.mjs` 与 Durable Objects 发布到 Cloudflare |
| `pnpm run check` | 使用 `node --check` 校验 `cloud/`、`local/` 与 `container/runner.mjs` 语法 |
| `pnpm test` | 运行桥接和工作区测试。平台专属测试与真实 Docker 用例按运行条件选择。 |
| `scripts/Setup.ps1` / `host-cli.mjs setup` | 初始化目录、生成凭据（DPAPI / Keychain / Secret Service / `0600`）与初始 `config.json` |
| `scripts/Install-NodeRuntime.ps1` / `local/node-toolchains.mjs` | 下载并校验对应平台官方 Node `24.22.1` SHA-256 与签名，安装到 `~/.agentdock-toolchains` |
| `scripts/Install-Hardened.ps1` / `host-cli.mjs install` | 部署所选模式的受保护运行副本与启动包装器。Docker 模式还固定镜像 SHA-256。 |
| `scripts/Manage.ps1` / `host-cli.mjs start\|stop\|status\|approve\|password` | 校验进程启动时间防 PID 复用与单实例互斥/Unix 套接字锁并驱动连接器 |
| `scripts/Rotate-Secrets.ps1` / `host-cli.mjs rotate-secrets` | 两步轮换云端与本地密钥（上传成功后再替换当前凭据；须先停机） |
| `scripts/acceptance-v2.mjs` / `verify-lifecycle.mjs` | 维护者显式运行的公网验收与停机重启探测脚本，测试数据均带有随机临时标识并执行清理 |

## 4. 轮换密钥与升级运行副本标准步骤

1. 先运行停止入口（Windows 为 `& "$env:USERPROFILE\.agentdock-bridge\Stop.cmd"`，Linux/macOS 为 `~/.agentdock-bridge/stop`）确保 `supervisor.json` 与 `connector-process.json` 对应进程已退出。
2. 轮换密码与隧道密钥时，在源码仓库目录运行 `.\scripts\Rotate-Secrets.ps1`（Windows）或 `node scripts/host-cli.mjs rotate-secrets`（Linux/macOS）。若云端上传失败，pending 凭据会保留以便修复网络后幂等重试；轮换后旧 OAuth 授权代次失效，所有 MCP 客户端需使用新密码重新登录。
3. 升级本地源码或容器依赖时，先运行 `pnpm test`。若更新 Docker 镜像，重新执行 `docker build`。再运行 `Install-Hardened.ps1` 或 `node scripts/host-cli.mjs install --workspace "<workspace-path>"` 刷新运行副本，最后重新执行 `pnpm run deploy` 与启动入口。
