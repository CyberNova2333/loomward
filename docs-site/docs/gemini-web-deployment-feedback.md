---
title: Gemini 网页端与 Windows 实战部署问题反馈与改进建议
description: 记录在 Windows + Docker Desktop + Edge/Chromium 环境下将 LoomWard 接入 Gemini 网页端（gemini.google.com/devmode）时遇到的真实兼容性问题、已验证修复与上游改进建议。
---

# Gemini 网页端与 Windows 实战部署问题反馈与改进建议

本文档基于在 **Windows 11 + Node 26 + Docker Desktop + Edge（Chromium）** 环境下从零部署 LoomWard 并接入 **Gemini 网页端开发者模式（`gemini.google.com/devmode`）** 的真实全链路排错过程整理，分为两部分：

1. **已定位并随本分支附带修复的 3 个兼容性问题**（均通过单测与真实线上验证）；
2. **建议作者评估的 5 项产品与工程改进点**（涉及安全策略权衡，本文仅提出方案与背景，不擅自弱化上游默认安全基线）。

---

## 一、已定位并随本分支修复的问题

### 1. Chromium / Edge 下 OAuth 2.1 表单授权被 `referrer-policy` 与 CSP `form-action` 双重拦截

* **复现路径**：
  1. 在 `https://gemini.google.com/devmode` 新增自定义 MCP，填入 `https://<PUBLIC_ORIGIN>/mcp`。
  2. Gemini 正常完成 `/.well-known/oauth-protected-resource/mcp`、`/.well-known/oauth-authorization-server` 与 `/register`（DCR 动态注册），并在新标签页打开 `GET /authorize?...&redirect_uri=https://oauth-redirect.googleusercontent.com/r/...`。
  3. 用户输入所有者密码并点击「登录并允许上述访问」（`POST /authorize`）。
* **现象与底层根因**：
  1. **现象 A：`403 {"error":"Origin is not allowed."}` / `Cross-origin authorization form rejected.`**  
     * 根因：`cloud/security.mjs` 的 `pageHeaders()` 设置了 `referrer-policy: no-referrer`。在 Chromium/Edge 中，`no-referrer` 会使同源 `<form method="post">` 请求将 `Origin` 头序列化为字符串 `'null'`，直接命中 `cloud/index.mjs` 外层 `allowedOrigin` 与 `AuthCoordinator` 内层 `origin !== publicOrigin(env)` 两处拒绝逻辑。
  2. **现象 B：第一次点确认页面无跳转，2 秒后再点报 `400 This authorization was not started in this browser; start again`**  
     * 根因：`pageHeaders()` 设置了 `content-security-policy: ... form-action 'self'`。用户第一次提交 `POST /authorize` 时密码校验其实已通过，服务端也已消费并清除一次性 `__Host-oauth-consent-*` Cookie（`Max-Age=0`），并返回 `303 See Other` 跳转到 `https://oauth-redirect.googleusercontent.com/...`。  
     * 但 Chromium/Edge 遵循 CSP3 规范，**会将 `form-action 'self'` 应用于表单提交后的 `303` 重定向链路**，导致跨源回调被浏览器静默拦截，页面停留在原表单；用户误以为未点击成功而再次提交，此时一次性 Cookie 已被第一次请求清空，从而必现 `This authorization was not started in this browser`。
     * 原集成测试 `cloud/integration.test.mjs` 基于 Node/Miniflare `fetch` 仅断言 `status === 303`，未经过真实浏览器的 CSP 导航检查，因此未能暴露该问题。
* **本分支修复**：
  * `cloud/security.mjs`：将 `pageHeaders()` 的 `referrer-policy` 由 `'no-referrer'` 调整为 `'same-origin'`（跨源仍不泄露 Referrer，同源表单可正常携带合法 `Origin`）；将 `form-action 'self'` 调整为 `form-action 'self' https: http://127.0.0.1:* http://localhost:*`，允许合法 HTTPS OAuth 回调链（含 `oauth-redirect.googleusercontent.com` → `gemini.google.com`）与本机回环回调。
  * `cloud/index.mjs`：仅针对 `POST /authorize`（仍受一次性浏览器绑定 Cookie + 句柄 + PBKDF2 密码三重保护）兼容隐私扩展可能发出的 `Origin: null`。
  * `cloud/security.test.mjs` / `cloud/integration.test.mjs`：补充对应断言并验证 42/42 全部通过。

### 2. CORS `allowedOrigin` 未包含 Gemini 网页端域名

* **问题**：`cloud/security.mjs` 中 `allowedOrigin` 仅硬编码放行 `origin`、`https://chatgpt.com` 与 `https://chat.openai.com`，未包含 `https://gemini.google.com`。
* **本分支修复**：将 `https://gemini.google.com` 加入 `allowedOrigin` 白名单，并在 `cloud/security.test.mjs` 增加测试覆盖。
* **进一步建议**：可考虑通过 `wrangler.jsonc` 环境变量（如 `ALLOWED_ORIGINS`）允许用户声明式追加自定义客户端来源，而无需改动源码。

### 3. Windows OneDrive 云同步目录（如默认 OneDrive 桌面）触发 `ReparsePoint` 误杀

* **复现路径**：Windows 11 开启 OneDrive 备份后，系统默认桌面路径为 `C:\Users\<user>\OneDrive\桌面`（或 `OneDrive\Desktop`）。该目录并非符号链接或目录联接（`$item.LinkType` 为空），但 Windows 云文件筛选器会为其打上 `IO_REPARSE_TAG_CLOUD`（即 `[IO.FileAttributes]::ReparsePoint` 属性位为真）。
* **问题**：`scripts/Install-Hardened.ps1` 与 `local/windows-acl.mjs` 直接按 `($item.Attributes -band [IO.FileAttributes]::ReparsePoint)` 一刀切拦截，导致用户将工作区指向 OneDrive 桌面或 OneDrive 下任意项目目录时，安装或文件写入直接报错 `Workspace must be an ordinary non-reparse directory` / `Reparse path`。
* **本分支修复**：改为精确判断 `$item.LinkType -in @('SymbolicLink','Junction')`，继续严格禁止符号链接与目录联接逃逸，同时不再误杀 OneDrive 云同步普通目录。

---

## 二、供作者评估的改进建议（未改动上游默认安全策略）

以下为实战接入 Gemini 网页端 + 第三方 MCP Hub 时暴露出的体验与架构痛点，因涉及安全边界权衡，本分支**未改动相关源码**，整理于此供作者参考设计：

### 1. 第三方 MCP Hub 的 `annotations` 强制写死 `destructiveHint: true` 导致客户端高频弹窗

* **现状**：`local/mcp-registry.mjs` 与 `local/mcp-client.mjs` 对所有外部聚合 MCP 工具统一覆写：
  ```js
  annotations: {
    readOnlyHint: false,
    destructiveHint: true,
    idempotentHint: false,
    openWorldHint: true,
  }
  ```
* **影响**：即使挂载的是本机回环可信 MCP 的纯只读工具（如 `list_dir`、`read_file`、`view_image`），Gemini 网页端也会因为看到 `destructiveHint: true` 对每个只读工具反复弹出高危操作确认框。
* **建议**：在 `mcp-servers.json` 增加显式、默认关闭的按服务信任选项（例如 `trustAnnotations: false`，仅限 `127.0.0.1` / `stdio` 本机受控服务启用），允许用户在明确知情后透传上游工具声明的 `readOnlyHint` / `destructiveHint`。

### 2. MCP `initialize.instructions` 与 `computer_context` 应动态感知已启用的外部 MCP Hub 工具

* **现状**：
  * `packages/host/src/pipeline.mjs` 的 `initialize.result.instructions` 仅描述了隔离容器和本地审批提示；
  * `local/sandbox.mjs` 的 `computer_context` 仅描述了 Linux Docker `/workspace` 边界（并声明 `no host home`）。
* **影响**：当用户通过 `plugins/mcp-hub` 聚合了本机 Windows 宿主机工具（如本机 AgentDock、SolidWorks/AutoCAD COM MCP 等）时，大模型首轮调用 `computer_context` 后很容易误判“自己只能访问 Linux 容器里的 `/workspace`”，而忽略已经注册在 `tools/list` 里的 `mcp__<server>__*` 宿主机工具。
* **建议**：当 `mcp-hub` 存在已启用且探测成功的外部服务时，在 `initialize.instructions` 与 `computer_context` 返回体中自动附带外部命名空间摘要（如 `external_mcp_servers: [{ id, name, tool_prefix }]`），明确区分“Linux Docker 沙箱工具”与“宿主机聚合 MCP 工具”的职责边界。

### 3. 单人开发者场景的分级本地审批策略

* **现状**：`local/request-policy.mjs` 与 `local/connector.mjs` 强制所有非豁免工具（含只读 `list_directory` / `read_file` / `search_files`）每次都必须通过 `Approve.cmd` 人工逐参确认。
* **影响**：在 Gemini 网页端等多步 Agent 连续检索代码或高频调用只读工具的场景下，每次工具调用都需要切回终端确认，否则容易触及 `/mcp` 的 110 秒超时；用户往往被迫直接修改源码绕过审批。
* **建议**：在保持默认 `requireLocalApproval: true` 为严格基线的前提下，可评估提供受控的分级策略（例如允许用户通过控制台显式开启「只读类工具自动放行」或「限定会话时长的审批授权」），避免用户走向“全有或全无”的硬改方案。

### 4. Windows 下的依赖安装、Docker 检测与开机自启体验

* **`pnpm` 版本切换提示**：仓库 `pnpm-lock.yaml` 绑定 `pnpm@12.6.0`，若宿主机全局安装的是较旧版本（如 pnpm 10.x）且本地 `.tools` 缓存损坏，直接运行 `pnpm install` 会报不可执行或 `ERR_PNPM_BROKEN_LOCKFILE`。建议在 README 快速开始补充 `npx -y pnpm@12.6.0 install --frozen-lockfile` 或 `corepack enable` 的排错说明。
* **Docker Desktop 未启动与自启脚本**：Windows 上 `Install-Hardened.ps1` 与 `docker build` 依赖 `desktop-linux` 引擎就绪；建议在快速开始/排错文档中增加 `docker info` 前置校验提示，并提供可选的 Windows 登录自启脚本示例（等待 `docker info` 就绪后再拉起 `Start.cmd`）。

### 5. 文档补充 Gemini 网页端接入与“沙箱边界 vs 宿主机 MCP”架构说明

* 建议在在线文档中补充 **Gemini 网页端（`gemini.google.com/devmode`）** 接入示例（包括 OAuth 回调域名 `oauth-redirect.googleusercontent.com`、个人双账号共用同一 `/mcp` 端点时各自 DCR 互不顶号的特点）。
* 建议在 FAQ 中用一句话讲清常见误区：**修改 Docker 挂载目录仅能扩展可见的宿主机文件范围，无法让 Linux 容器看到 Windows 宿主机的进程或终端**；如需操作 Windows 宿主机进程、桌面软件或 COM 自动化（如 CAD/EDA MCP），应通过 `plugins/mcp-hub`（运行在宿主机侧的 `stdio` / `Streamable HTTP` 聚合器）接入，而非扩大容器挂载范围。
