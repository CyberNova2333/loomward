---
title: 接口与扩展契约
description: 详述 LoomWard 的安全假设、云端 HTTP 与 OAuth 2.1 契约、Docker 与原生模式的工具清单、本机批准/防重放顺序及容器沙箱约束。
---

# 接口与扩展契约

本页定义跨云端边缘网关、本机连接器与所选执行模式的**对外协议与安全不变量**，并回答二次开发或接入客户端时的扩展问题。

## 能力边界与安全假设

系统围绕“**个人所有、按次批准、限制工具范围**”构建，以下安全边界直接由源码硬编码约束：

| 边界项 | 源码保证 | 不覆盖的风险范围 |
| --- | --- | --- |
| 身份模型 | 单所有者模式（`userId: "owner"`），`PUBLIC_ORIGIN` 限定访问主机与 CORS | 不支持多用户隔离；修改密钥会联动失效全部历史授权 |
| 传输信任 | Cloudflare Workers 强制 HTTPS（回环测试除外），同意书页面零脚本 CSP（禁止一切内联/外链 JS） | Cloudflare 与上游大模型平台仍可看到经过 `/mcp` 的工具参数与响应正文 |
| 本地批准 | 非豁免工具绑定完整参数 SHA-256 摘要，先消费 `.approved.json` 再写 24 小时 `RequestReceipts` | 批准通过后的网络超时（`504`）不等于无副作用；禁止自动重放同一桥接 ID |
| 工程目录访问 | 默认 Docker 将单一工作区挂载到 `/workspace`。原生模式直接访问已登记的 1 至 32 个宿主目录。跳过软链接、多硬链接与含显式 NTFS ACL 的替换 | 项目根目录内对已批准的工具刻意可读写；工程内密钥文件与不可信提示词须靠人工在 `Approve.cmd` / `approve` 审阅 |
| 宿主平台 | Windows 使用 DPAPI + `windows-acl.mjs`；Linux/macOS 使用 `host-safety.mjs` + `host-secrets.mjs`（Keychain / Secret Service / `0600`） | 无头 Linux 宿主在无 Keyring 会话时依赖 `0600` 私有凭据文件，防容器与跨用户读取但不如 DPAPI/Keychain 防同用户离线备份 |

---

<span id="cloud-oauth-relay"></span>

## 云端 HTTP 与 OAuth 2.1 接口契约

由 `cloud/index.mjs` 与 `cloud/relay.mjs` 对外暴露的端点与协议限制如下：

### 端点与限流矩阵

| 路径 | 方法与认证 | 限流与负载上限 | 行为与状态码 |
| --- | --- | --- | --- |
| `/` | `GET`（公开） | — | 返回零脚本 Primer 风格网关说明页，展示 `PUBLIC_ORIGIN/mcp` |
| `/healthz` | `GET` / `HEAD`（公开） | — | 查询 `BridgeRelay /status`：在线返回 `200`（`{ "ok": true, "connectorOnline": true }`），否则 `503` |
| `/bridge` | `GET` `Upgrade: websocket`，`Bearer <BRIDGE_TOKEN>` | 密钥不少于 32 字符 | 建立单连接器 WebSocket；若已有在线或宽限期内连接返回 `409` |
| `/.well-known/oauth-authorization-server`<br>`/.well-known/oauth-protected-resource/mcp` | `GET`（公开） | — | OAuth 2.1 元数据发现，声明受保护资源 `<origin>/mcp` 与四项作用域 |
| `/register` | `POST`（公开 DCR） | `20 次 / 3600 秒`；Body 上限 `16,384 B` | 动态注册回调 URI（1–10 个），`client_name` 最长 `120` 字符（注册有效期 90 天） |
| `/authorize` | `GET` / `POST`（所有者登录） | `GET: 30 / 600 秒`；`POST: 8 / 600 秒`；Body `8,192 B` | 强制 PKCE `S256`（43 字符）；自动包含 `computer:read`；表单句柄 `10` 分钟有效；校验 `Origin` 与 PBKDF2-SHA256 密码 |
| `/oauth/token` | `POST`（`x-www-form-urlencoded`） / `OPTIONS` | `120 次 / 60 秒`；Body `16,384 B` | 禁止重复表单参数（`resource` 除外）；拦截已用授权码；检测刷新令牌复用并整族撤销；同步承担 RFC 7009 令牌撤销（支持表体 `client_id`、Basic 或 UTF-8 解码 JWT `client_assertion`） |
| `/mcp` | `POST`（OAuth Bearer） / `OPTIONS` | `MAX_RPC_BYTES = 1 MiB`；回传 `2 MiB` | JSON-RPC 2.0；校验 `MCP-Protocol-Version`（`2025-03-26`、`2025-06-18`、`2025-11-25`）；超时 `110s` 返回 `504` |

### OAuth 作用域、代次与中继通道

- **作用域清单**：`computer:read`（基础方法与只读工具）、`computer:write`（写/改/删文件，必同时具备 `computer:read`）、`computer:execute`（Docker 命令或已登记原生服务的启停，同时要求 `computer:read`）、`offline_access`（允许保留 30 天刷新令牌；未获批准则令牌端点响应删除 `refresh_token`）。访问令牌默认有效期 `3600` 秒。
- **密码代次隔离**：`AuthCoordinator` 实例名为 `owner-v2-${sha256(OWNER_PASSWORD_HASH)}`；一旦密码改变即切到全新 SQLite Durable Object，旧令牌立即失效。
- **CORS 策略**：仅向受检的 `PUBLIC_ORIGIN`、`https://chatgpt.com`、`https://chat.openai.com` 及其受控子域返回非 HTML CORS 响应头（保留 `Retry-After`、去重 `Vary: Origin`），支持 `/register`、`/oauth/token`、`/mcp` 与 `/.well-known/*` 的 `OPTIONS` 预检，并显式暴露 `WWW-Authenticate`、`MCP-Session-Id`、`MCP-Protocol-Version`。
- **并发与活性窗口**：`BridgeRelay` 等待首包心跳宽限 `10,000 ms`（`FIRST_HEARTBEAT_GRACE`），收到响应后在线上限 `65,000 ms`（`HEARTBEAT_MAX_AGE`）。普通 `/mcp` 通道共享 `16` 个并发槽，`stop_command` 独占 `4` 个并发槽（单客户端上限 `2` 个）。

---

<span id="local-approval-replay"></span>

## 本地精确批准、工具清单与防重放契约

### 默认 Docker 模式的 10 项内置工具

下表列出默认 Docker 模式的内置工具及预算。`tools/list` 按当前安装模式和本机能力开关返回实际可用的工具。

| 工具名称 | 所需作用域 | 是否免 `Approve.cmd` / `approve` | 硬性输入与输出约束 |
| --- | --- | --- | --- |
| `computer_context` | `computer:read` | 是（豁免） | 返回工作区挂载路径、容器镜像摘要、并发限制与安全提醒 |
| `list_directory` | `computer:read` | 否（须批准） | 按文件系统顺序返回目录条目；`limit` 范围 `1..1000`（默认 `200`），不跟进符号链接 |
| `read_file` | `computer:read` | 否（须批准） | 按 UTF-8 完整字符切分；`max_bytes` 范围 `1..262144`（默认 `65536`）；拒绝二进制与非法 UTF-8；全量读取返回 `sha256` |
| `search_files` | `computer:read` | 否（须批准） | 字面匹配（`content` / `name`）；默认忽略 `.git`、`node_modules`、`.wrangler` 与 `> 1 MiB` 文件；预算上限 `128` 目录 / `5000` 条目 / `2000` 文件 / `16 MiB` / `5s` |
| `write_file` | `computer:read` + `computer:write` | 否（须批准） | 内容上限 `1 MiB` UTF-8；覆盖已有文件须显式传 `overwrite: true`（可选 `expected_sha256`） |
| `edit_file` | `computer:read` + `computer:write` | 否（须批准） | `old_text` 在文件中必须唯一出现；支持 `expected_sha256` 乐观并发检查；结果上限 `1 MiB` |
| `delete_file` | `computer:read` + `computer:write` | 否（须批准） | 仅删除单一普通文件（不可删目录或递归删除）；支持 `expected_sha256` |
| `exec_command` | `computer:read` + `computer:execute` | 否（须批准） | 命令上限 `32,768 B`；`sync` 时限 `100..60,000 ms`（默认 `30s`），`background` `100..3,600,000 ms`（默认 `300s`）；输出上限 `131,072 B`；`network` 默认 `none`；最多 `4` 个活跃命令、`64` 条内存历史 |
| `command_status` | `computer:read` + `computer:execute` | 是（豁免） | 校验 `job.ownerClient === authorization.clientId`，仅限当前连接器会话期内任务 |
| `stop_command` | `computer:read` + `computer:execute` | 是（豁免） | 校验客户端归属后执行 `docker rm -f` 与进程树终止；幂等重试安全 |

> **兼容注意**：`cloud/index.mjs` 已移除历史兼容工具名 `agentdock_context` 与 `get_command`，与 `BUILTIN_TOOL_SCOPES`（`packages/cloud-relay/src/protocol.mjs` 及 `local/request-policy.mjs`）保持一致；远端 MCP 调用应统一使用 `computer_context` 与 `command_status`。

### 原生模式的工具与审批

`computer_context` 返回宿主平台、登记目录、默认工作目录和服务清单。原生模式沿用上表的六项文件工具，以安装账户的系统权限访问登记目录。相对路径从默认目录解析。三个容器命令工具仅在 Docker 模式提供。

| 宿主工具 | 所需作用域 | 本机批准与参数限制 |
| --- | --- | --- |
| `list_processes` | `computer:read` | 逐次批准。每页最多 128 项，只返回 PID 和可执行文件名。可按名称子串筛选并用 `after_pid` 翻页。 |
| `service_status` | `computer:read` | 逐次批准。`name` 必须来自登记清单。 |
| `start_service`、`stop_service` | `computer:read` + `computer:execute` | 逐次批准。仅向系统服务管理器提交指定服务的启停请求，随后可查询状态。 |

登记至少一个服务后才提供三个服务工具。进程和服务状态查询受只读能力开关控制，服务启停受执行能力开关控制。原生请求的批准摘要还绑定运行模式、默认工作目录，以及目录和服务清单的策略摘要。[原生模式配置](/docs/configuration#宿主原生模式)

### 本地批准与防重放顺序契约

1. **信封预算与结构**：连接器使用 `boundedJson` 限定单条请求不超过 `20,000` 个 JSON 节点与 `32` 层嵌套；信封时效窗口不超过 `110` 秒。
2. **批准对象摘要与预算**：`approvalSubject` 对来源、授权、方法、参数及原生模式下的 `execution` 上下文规范排序并求 SHA-256；紧凑 JSON 待批准文件上限 `1,200,000` 字节（超限返回 `APPROVAL_RECORD_TOO_LARGE`），批准标记上限 `512` 字节，单次批准有效期 `5` 分钟，全局待批队列上限 `64`（单客户端 `8`）。
3. **消费与账本顺序**：敏感调用执行前，按“先 `RequestReceipts.inspect` → 再 `LocalApprovals.authorize`（**校验匹配并 `unlink` 删除 `.approved.json` 与 `.request.json`**）→ 再 `RequestReceipts.claim`（写 `24` 小时持久账本，上限 `10,000` 条）→ 最后调用所选运行时”严格执行。
4. **控制防重放分离**：普通豁免/协议调用使用 `TransientReceipts`（`1000` 条 / 单客户端 `100` / `120s`）；`stop_command` 使用独立 `StopReceipts`（`128` 条 FIFO 淘汰），互不饿死。

---

<span id="container-sandbox-policy"></span>

## 容器沙箱、文件策略与 ACL 边界

Docker 模式的命令或文件调用由 `local/sandbox.mjs` 传入严格受限的 Docker 参数启动一次性容器：

```text
docker create --init --rm -i --pull never --name agentdock-<uuid>
  --label cbnv.agentdock.install=<24-hex> --log-driver none --restart no
  --read-only --user 0:0 --cap-drop ALL --cap-add SETUID --cap-add SETGID
  --security-opt no-new-privileges=true --pids-limit 256
  --memory 2g --memory-swap 2g --cpus 2 --network <none|bridge>
  --mount type=bind,src=<workspace>,dst=/workspace
  --tmpfs /tmp:rw,nosuid,nodev,size=512m,mode=1777
  --tmpfs /home/developer:rw,nosuid,nodev,size=512m,uid=<1000|host-uid>,gid=<1000|host-gid>,mode=700
  <sha256-pinned-image>
```

- **租约心跳与降权执行**：容器 PID 1（`container/runner.mjs`）每 `2` 秒核查宿主标准输入写入的 `{"type":"lease"}`（宿主每 `5` 秒发送一次），超 `20` 秒断连或关闭即以退出码 125 自杀；实际命令（`bash --noprofile --norc`）与文件进程（`file-worker.mjs`，固定 `allowExec: false`，标准输入上限 `1,400,000` 字节）在 Windows/macOS Docker Desktop 下默认降权为 UID/GID `1000`，在原生 Linux 上通过 `AGENTDOCK_CHILD_UID`/`AGENTDOCK_CHILD_GID` 与 `/home/developer` tmpfs 映射为非 root 宿主 UID/GID。
- **路径、编码与链接守卫**：`local/file-safety.mjs` 禁止孤立 UTF-16 代理项、`\0`、Windows 设备名（`con`/`nul`/`com1` 等）、NTFS 备用流（`:`）、逐级 `lstat` 命中符号链接/目录联接与多硬链接（`nlink !== 1`）；读取后校验 `dev:ino:size:mtimeMs:ctimeMs` 稳定；新建文件先用 `O_EXCL` 写同目录临时文件再原子硬链接发布。
- **Windows DACL 替换守卫**：在 `win32` 宿主上，`edit_file` 与 `write_file(overwrite=true)` 前置调用只读 PowerShell 检查宿主真实路径与所有父目录，发现受保护 ACL、非规范顺序、显式非继承权限规则或所有者不匹配时直接拒绝覆盖。
- **清理故障降级**：`docker rm -f` 无法确认容器已清除时置 `closed = true`，立即拒绝所有新文件与命令调用，同时保留属主客户端对自己已有任务的 `command_status` / `stop_command`。

---

## 扩展与集成 FAQ

### 如何临时关闭命令执行或禁止容器出网？

可在本机控制台的“能力与服务”关闭 Docker 命令执行。要禁止容器出网，停止连接器后重新运行受保护安装器，在 Windows 指定 `-AllowOutbound:$false`，在 Linux 或 macOS 指定 `--allow-outbound false`，再重启连接器。同一模式升级会沿用未指定的设置。

### 如何更换绑定的项目根目录或修改 `PUBLIC_ORIGIN`？

- 更换 Docker 挂载的工作区路径：停止连接器后重新运行 `.\scripts\Install-Hardened.ps1 -Workspace "<new-workspace-path>"`（Windows）或 `node scripts/host-cli.mjs install --workspace "<new-workspace-path>"`（Linux/macOS）。Docker 只接受一个工作区。原生模式可通过 `-ExtraWorkspace` 或 `--extra-workspace` 加入其他目录。
- 更换云端网关域名：更新 `wrangler.jsonc` 中的 `vars.PUBLIC_ORIGIN`，重新执行 `pnpm run deploy`，并在本机 `config.json` 更新 `origin` 后重启连接器；现有待批准请求与 OAuth 客户端回调将按新源重新对齐。

### 二次开发新增一个 MCP 工具必须同时改哪些位置？

为了维持双边纵深防御，至少须同步修改以下四处边界并补充回归测试：
1. `cloud/index.mjs`（将该工具纳入 `READ_TOOLS` / `WRITE_TOOLS` / `EXEC_TOOLS` 作用域归类）；
2. `local/request-policy.mjs`（加入 `toolScopes` 白名单，若非只读豁免则维持 `requiresApproval` 默认强制批准）；
3. 在相应模式的实现中更新严格的 JSON Schema 和参数检查。共用文件工具见 `local/tools.mjs`，Docker 命令见 `local/sandbox.mjs`，宿主进程或服务见 `local/native-services.mjs`。
4. `test/` 与 `cloud/` 对应测试文件，保证无效 Unicode、超限负载与越权调用均被拦截。
