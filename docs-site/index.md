---
layout: home

hero:
  image:
    src: /brand/icon-256.png
    alt: LoomWard · 织盾
  name: LoomWard · 织盾
  text: 单人远程 MCP 桥接与本地 Agent 安全管控平台
  tagline: 通过 Cloudflare Workers OAuth 2.1 + PKCE 鉴权与中继，由 Windows、macOS 或 Linux 本机连接器逐次审批。默认用 Docker 执行文件与命令操作，也可选择宿主原生模式管理多个工作区、查看进程和启停登记服务。
  actions:
    - theme: brand
      text: 起步与配置部署
      link: /docs/
    - theme: alt
      text: API 与组件参考
      link: /api-reference/
    - theme: alt
      text: 接口与安全契约
      link: /docs/contracts
    - theme: alt
      text: 架构与源码导览
      link: /docs/architecture

features:
  - title: 边缘 OAuth 2.1 + 代次隔离
    details: 拆分为 AuthCoordinator 与 BridgeRelay 双 SQLite Durable Objects，强制 PKCE S256、零脚本 CSP 同意书与密码轮换代次作废。
  - title: 本机单次精确批准与持久账本
    details: 文件、进程查询与服务操作按完整参数摘要在本机批准。环境摘要与 Docker 作业状态或停止指令豁免。
  - title: Linux 只读容器与宿主守卫
    details: 丢弃多余内核权能、非特权 UID 与默认断网执行，并拒绝越界符号链接、非法 UTF-16 与剥离自定义 NTFS ACL 的替换。
---

::: info 正式文档与旧入口
当前正式文档位于 [docs.cbnv.me/loomward](https://docs.cbnv.me/loomward/)。旧站及旧文档路径保留原地址，各入口可能对应不同部署版本；选择执行模式时请核对正式文档的默认 Docker、可选宿主原生模式说明。旧路径不自动重定向。
:::


## 能力定位与明确边界

::: info 能做到什么程度（已实现能力）
- **单人 OAuth 2.1 + PKCE 远程桥接**：云端拆分授权（`AuthCoordinator`）与长连接中继（`BridgeRelay`）双 SQLite DO，通过 `WSS /bridge` 反向连回本机，无需路由器开端口。
- **逐参数 `Approve.cmd` / `approve` 与先消费防重放**：除 `computer_context`、`command_status`、`stop_command` 外，全部读写与执行工具须在本机人工确认完整参数 SHA-256 摘要，并先删 `.approved.json` 再记入 24 小时持久账本。
- **默认 Docker 模式的 10 项内置工具**：运行于 `--init`、`--read-only`、`--cap-drop ALL`（仅留 `SETUID`/`SETGID`）、非特权 UID/GID（Windows/macOS 为 `1000`，原生 Linux 按非 root 宿主映射）、`--network none` 的一次性 Linux 容器内，并检查 Windows NTFS DACL 与 `expected_sha256` CAS。
- **可选宿主原生模式**使用受保护安装账户访问多个登记目录，可列出进程，并在登记服务后查询状态或请求启停。安装时选择模式。[宿主原生配置](/docs/configuration#宿主原生模式)
:::

::: warning 明确不能做什么（非目标与硬限制）
- **单人属主与宿主边界**：每次安装只有一个 `owner`。Docker 挂载一个 `/workspace`，原生模式允许同一所有者登记多个宿主目录。Windows 采用 DPAPI 与 NTFS ACL 保护，macOS 默认使用 Keychain，无头 Linux 若无 Keyring 会话将使用 `0600` 私有凭据文件（`posix-file`）。
- **不是端到端盲传输**：Cloudflare Worker 与上游 AI 客户端平台依然可见经过 `/mcp` 的参数与结果正文，且已批准的工程目录内文件可被工具读取（须自行防范目录内文本提示词注入）。
- **严格负载上限与清理闭锁**：`POST /mcp`（仅 JSON-RPC 2.0，无 SSE 流）限制入站 `1 MiB` / 回包 `2 MiB` / `110s` 超时。Docker 模式下，若 `docker rm -f` 清理未获确认，连接器立即闭锁拒接新任务。
:::

## 系统架构全景

<DiagramFrame
  src="/diagrams/worker-architecture.html"
  title="LoomWard · 织盾 拓扑视图（支持平移、缩放与节点探查）"
  aspect="940 / 448"
  new-tab-label="在新窗口全屏打开 ↗"
/>

> **实现口径提示**：拓扑图展示默认 Docker 模式下从边缘网关到隔离沙箱的四段分工；当前源码实际采用的协议与接口为 `POST /mcp`（JSON-RPC 2.0，而非 SSE 流）、`OAuth 2.1 + PKCE (S256)`、连接器主动发起的 `WSS /bridge` 长连接以及本地经 `Approve.cmd` / `approve` 确认后的 `docker start --attach` 容器执行。

## 本地验证与客户端接入摘要

在 Node.js 24+ 与 `pnpm@12.6.0` 环境验证源码语法与跨平台测试（平台专属或依赖真实 Docker 守护进程的用例会自动跳过）：

```sh
pnpm install --frozen-lockfile
pnpm run check
pnpm test
```

实际生产配置须依次完成 Cloudflare Worker 部署（`wrangler deploy`）与本机受保护运行副本安装（Windows 使用 `Setup.ps1` + `Install-Hardened.ps1`，Linux / macOS 使用 `node scripts/host-cli.mjs setup` + `install`）。在远端 MCP 客户端填入你的网关端点：

```text
https://<your-bridge-domain>/mcp
```

## 文档分层导航

::: tip 按照读者需求快速跳转
- **首次部署个人工作区的开发者**：阅读 [项目定位与部署流程](/docs/) 与 [配置矩阵与运维脚本](/docs/configuration)，掌握 Worker、DPAPI/Keychain/Secret Service 凭据、固定镜像、`.agentdock-bridge` 安装与密码轮换；
- **遇到离线 503、待批阻断或清理停机**：查阅 [部署与运行排错 FAQ](/docs/faq)，按 `healthz`、`Approve.cmd`/`approve`、权限报错与 `cleanup_confirmed` 快速定位根因；
- **评估权限模型、接入客户端或审计接口**：查阅 [OAuth、工具、批准与沙箱契约](/docs/contracts)，核对端点速率上限、4 个作用域、两种模式的工具清单和审批边界；
- **阅读源码、追踪端到端链路或准备提交改动**：查阅 [架构全景与安全决策](/docs/architecture)、[一次请求端到端走查](/docs/walkthrough) 与 [源码目录与测试地图](/docs/code-map)。
:::
