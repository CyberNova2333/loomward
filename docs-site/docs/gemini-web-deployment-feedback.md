---
title: Gemini 网页端与 Windows 实战部署问题反馈与改进建议
description: 记录在 Windows + Docker Desktop + Edge/Chromium 环境下将 LoomWard 接入 Gemini 网页端（gemini.google.com/devmode）时遇到的真实兼容性问题、已验证修复与上游改进建议。
---

# Gemini 网页端与 Windows 实战部署问题反馈与改进建议

本文档基于在 **Windows 11 + Node 26 + Docker Desktop + Edge（Chromium）** 环境下从零部署 LoomWard 并接入 **Gemini 网页端开发者模式（`gemini.google.com/devmode`）** 的真实全链路排错过程整理，分为两部分：

1. **已定位并随本分支附带修复的 2 项云端 OAuth / CORS 兼容性问题**（均严格保持最小权限边界并通过单测与线上验证）；
2. **Windows OneDrive 排错说明与供作者评估的 5 项产品/工程改进点**（遵循 `AGENTS.md` 安全红线，不擅自弱化上游默认安全基线）。

---

## 一、已定位并随本分支修复的问题

### 1. Chromium / Edge 下 OAuth 2.1 表单授权被 `Referrer-Policy` 降级与 CSP `form-action 'self'` 双重拦截

* **复现路径**：
  1. 在 `https://gemini.google.com/devmode` 新增自定义 MCP，填入 `https://<PUBLIC_ORIGIN>/mcp`。
  2. Gemini 正常完成 `/.well-known/oauth-protected-resource/mcp`、`/.well-known/oauth-authorization-server` 与 `/register`（DCR 动态注册），并在新标签页打开 `GET /authorize?...&redirect_uri=https://oauth-redirect.googleusercontent.com/r/...`。
  3. 用户输入所有者密码并点击「登录并允许上述访问」（`POST /authorize`）。
* **现象与规范根因**：
  1. **现象 A：`403 {"error":"Origin is not allowed."}` / `Cross-origin authorization form rejected.`**  
     * 规范根因：依据 **WHATWG Fetch Standard**（*append a request `Origin` header* 算法），对于非 CORS 模式的 `POST` 表单导航，若文档响应头设置了 `Referrer-Policy: no-referrer`，浏览器须省略 `Referer` 并将请求的 `Origin` 头降级序列化为字面量 `"null"`（需注意这不同于沙箱 `iframe` / `data:` URL 等**不透明源（opaque origin）**场景，服务端不应放行 `Origin: null`）。原 `cloud/security.mjs` 中 `pageHeaders()` 设置了 `referrer-policy: no-referrer`，导致合法的同源表单 `POST /authorize` 携带 `Origin: null`，从而被严格的 `Origin` 校验拒绝。
  2. **现象 B：第一次点确认页面无跳转，2 秒后再点报 `400 This authorization was not started in this browser; start again`**  
     * 规范根因：`pageHeaders()` 原设置 `content-security-policy: ... form-action 'self'`。用户第一次提交 `POST /authorize` 时密码校验其实已通过，服务端也已消费并清除一次性 `__Host-oauth-consent-*` Cookie（`Max-Age=0`），并返回 `303 See Other` 跳转到 `https://oauth-redirect.googleusercontent.com/...`。  
     * 但 Chromium/Edge 遵循 CSP3 规范，**会将 `form-action 'self'` 应用于表单提交后的 `303` 重定向链路**，导致跨源回调被浏览器静默拦截，页面停留在原表单；用户误以为未点击成功而再次提交，此时一次性 Cookie 已被第一次请求清空，从而必现 `This authorization was not started in this browser`。
     * 原集成测试 `cloud/integration.test.mjs` 基于 Node/Miniflare `fetch` 仅断言 `status === 303`，未经过真实浏览器的 CSP 导航检查，因此未能暴露该问题。
* **本分支最小权限修复**：
  * `cloud/security.mjs`：
    * 将 `pageHeaders()` 的 `referrer-policy` 由 `'no-referrer'` 调整为 `'same-origin'`（跨源仍不发送 Referrer，同源表单 `POST /authorize` 正常发送真实 `Origin`；**服务端继续严格拒绝 `Origin: null`**，不放开不透明源提交）。
    * 默认 `pageHeaders()` 保持严格的 `form-action 'self'`；新增 `safeFormActionOrigin()` 与 `pageHeaders({ formActionOrigins })`，仅允许合法的 `https:` 来源或本机回环（`localhost` / `127.0.0.1` / IPv6 `[::1]`），**绝不放开通配 `https:`**。
  * `cloud/index.mjs`：仅在 `showConsent()` 中基于已通过 OAuth 校验的 `authRequest.redirectUri` 精确计算 `formActionOrigins`（含 IPv6 回环 `http://[::1]:<port>`；仅当回调为 `https://oauth-redirect.googleusercontent.com` 时补充其后续跳转目标 `https://gemini.google.com`）。
  * `cloud/security.test.mjs` / `cloud/integration.test.mjs`：补充 `Origin: null` 拒绝、`GET /` 维持 `form-action 'self'`、IPv6 回环 `http://[::1]:4321/callback` 授权跳转及 Gemini 回调精确 `form-action` 断言，全部通过。

### 2. CORS `allowedOrigin` 补充 Gemini 网页端域名并同步安全文档

* **问题**：`cloud/security.mjs` 中 `allowedOrigin` 仅放行 `origin`、`https://chatgpt.com` 与 `https://chat.openai.com`，未包含 `https://gemini.google.com`。
* **本分支修复**：将 `https://gemini.google.com` 加入 `allowedOrigin` 白名单，同步更新 `docs-site/docs/contracts.md`、`repo-docs/modules/cloud-oauth-and-relay.md` 安全边界说明，并在测试中补充验证。
* **进一步建议**：可考虑通过 `wrangler.jsonc` 环境变量（如 `ALLOWED_ORIGINS`）允许用户声明式追加自定义客户端来源，而无需改动源码。

---

## 二、Windows OneDrive 排错说明与供作者评估的改进建议

以下内容遵循 `AGENTS.md` 安全要求，**本分支不弱化任何上游默认安全策略**，仅整理排错说明与改进建议供维护者参考：

### 1. Windows OneDrive 云同步目录（如默认 OneDrive 桌面）触发 `ReparsePoint` 拦截说明

* **现象**：Windows 11 开启 OneDrive 备份后，系统默认桌面路径为 `C:\Users\<user>\OneDrive\桌面`（或 `OneDrive\Desktop`），带有 Windows 云文件 `ReparsePoint` 属性位，运行 `Install-Hardened.ps1` 或 `windows-acl.mjs` 会触发 `Workspace must be an ordinary non-reparse directory` / `Reparse path`。
* **安全边界（按 `AGENTS.md` 保留严格拦截）**：在 Windows PowerShell 5.1 下不能依赖 `LinkType` 替代 `ReparsePoint` 检查，且不应将宿主用户目录（如桌面或 OneDrive 根目录）直接挂载进容器；因此**保持 `Install-Hardened.ps1` 与 `local/windows-acl.mjs` 对 `ReparsePoint` 的严格拒绝不变**。
* **建议**：在排错文档中明确提示 Windows 用户避开 OneDrive 同步目录，使用独立的非 OneDrive 本地工程目录（如 `D:\Projects`）作为 `-Workspace`，并在报错信息中给出清晰指引。

### 2. 第三方 MCP Hub 的 `annotations` 强制写死 `destructiveHint: true` 导致客户端高频弹窗

* **现状**：`local/mcp-registry.mjs` 与 `local/mcp-client.mjs` 对所有外部聚合 MCP 工具统一覆写 `readOnlyHint: false, destructiveHint: true`。
* **影响**：即使挂载的是本机回环可信 MCP 的纯只读工具（如 `list_dir`、`read_file`、`view_image`），Gemini 网页端也会因为看到 `destructiveHint: true` 对每个只读工具反复弹出高危操作确认框。
* **建议**：在 `mcp-servers.json` 增加显式、默认关闭的按服务信任选项（例如 `trustAnnotations: false`，仅限 `127.0.0.1` / `stdio` 本机受控服务启用），允许用户在明确知情后透传上游工具声明的 `readOnlyHint` / `destructiveHint`。

### 3. MCP `initialize.instructions` 与 `computer_context` 应动态感知已启用的外部 MCP Hub 工具

* **现状**：`packages/host/src/pipeline.mjs` 的 `initialize.result.instructions` 与 `local/sandbox.mjs` 的 `computer_context` 仅描述了 Linux Docker `/workspace` 边界。
* **影响**：当用户通过 `plugins/mcp-hub` 聚合了本机 Windows 宿主机工具（如本机 AgentDock、SolidWorks/AutoCAD COM MCP 等）时，大模型首轮调用 `computer_context` 后很容易误判“自己只能访问 Linux 容器里的 `/workspace`”，而忽略已经注册在 `tools/list` 里的 `mcp__<server>__*` 宿主机工具。
* **建议**：当 `mcp-hub` 存在已启用且探测成功的外部服务时，在 `initialize.instructions` 与 `computer_context` 返回体中自动附带外部命名空间摘要（如 `external_mcp_servers: [{ id, name, tool_prefix }]`），明确区分“Linux Docker 沙箱工具”与“宿主机聚合 MCP 工具”的职责边界。

### 4. 单人开发者场景的分级本地审批策略

* **现状**：`local/request-policy.mjs` 与 `local/connector.mjs` 强制所有非豁免工具（含只读 `list_directory` / `read_file` / `search_files`）每次都必须通过 `Approve.cmd` 人工逐参确认。
* **影响**：在 Gemini 网页端等多步 Agent 连续检索代码或高频调用只读工具的场景下，每次工具调用都需要切回终端确认，否则容易触及 `/mcp` 的 110 秒超时。
* **建议**：在保持默认 `requireLocalApproval: true` 为严格基线的前提下，可评估提供受控的分级策略（例如允许用户通过控制台显式开启「只读类工具自动放行」或「限定会话时长的审批授权」）。

### 5. Windows 下的依赖安装、Docker 检测与架构文档补充

* **`pnpm` 版本切换提示**：仓库 `pnpm-lock.yaml` 绑定 `pnpm@12.6.0`，若宿主机全局安装旧版 pnpm（如 10.x）且本地 `.tools` 缓存损坏，建议在 README 补充 `npx -y pnpm@12.6.0 install --frozen-lockfile` 或 `corepack enable` 的排错说明。
* **Docker Desktop 检测与自启示例**：建议在文档补充 `docker info` 前置校验提示及可选的 Windows 登录自启脚本示例。
* **沙箱边界澄清**：建议在 FAQ 中明确说明——**修改 Docker 挂载目录仅能扩展可见的宿主机文件范围，无法让 Linux 容器看到 Windows 宿主机的进程或终端**；如需操作 Windows 宿主机进程或 COM 自动化（如 CAD/EDA MCP），应通过运行在宿主机侧的 `plugins/mcp-hub` 聚合接入，同时可补充 Gemini 网页端（`gemini.google.com/devmode`）接入示例及双账号共用同一 `/mcp` 端点时各自 DCR 互不顶号的行为说明。
