# 阅读质量审计

这是 2026-11-15 升级到 Standard 指南后的阅读质量复核，检验读者能否从零理解端到端交接链路、定位三大核心子系统边界，并严格区分当前 Linux 环境实测与 Windows/公网历史快照。

## 读者模拟

| 检查问题 | 从指南得到的答案 |
| --- | --- |
| 主路径是什么 | 远端 MCP 请求经过云端 OAuth 与中继、受保护连接器（Windows / macOS / Linux）二审与人工精确批准、防重放记账，最终进入 Linux 容器执行并返回受限结果 |
| 难点是什么 | 云端有效令牌不等于可执行权；参数批准摘要、一次性消费、持久防重放和容器清理失败退守必须跨进程严密衔接 |
| 阶段如何衔接 | `AuthCoordinator` 验权与装信封 → `BridgeRelay` WSS 转发 → `startLoomWardDaemon` / `ToolDispatchPipeline` 预查与待批入队 → `Approve.cmd`/`approve` 或单源控制台人工放行 → 先删批准后写 `RequestReceipts` → `createSandboxRuntime` 或宿主原生执行 |
| 失败和边界在哪里 | 云端仍是可信中继；Windows 使用 DPAPI 与 NTFS ACL，macOS/Linux 依平台使用 Keychain/Secret Service 或 `0600` 文件；工作区项目刻意对容器可读写，工程内秘密仍可被已批准操作读取；超时不能推定无副作用 |
| 清理失败后还能做什么 | `closed` 置位后拒绝一切新文件或命令请求，但属主客户端仍可查询和停止自己的在途任务；`cleanup_confirmed: false` 不会伪装成功 |
| 如何验证理解 | 运行 `pnpm run check` 与 `pnpm run test:ci`（当前 Linux 下 320 项中 301 通过 / 0 失败 / 19 项 Windows 专属及 Docker 开关测试跳过）及 `pnpm run layering`（12 项全通过）；跨平台 VM 与 Docker 实机验证快照见[指南变更记录](../change-log.md) |
| 从哪里改 | [代码地图](../code-map.md)按 `cloud/`、`local/`、`container/`、`scripts/`、`test/` 列出全部文件、关键符号与对应回归测试 |
| 如何知道某版本已部署 | 核对[修复与验证快照](../../SECURITY-FIXES.md)中记录的提交锚点、镜像摘要与公网验收记录，文档构建成功不代表线上服务已更新 |

## 可证伪性与后续问题

证伪检查：若任一已修改参数仍命中旧 `.approved.json`、若连接器在写 `RequestReceipts` 之前执行 `runtime.handleRpc`、或若 `BridgeRelay` 允许同客户端旧代次在密码变更后继续访问 `/mcp`，则文档对应结论立即失效，应先对照 `test/connector.test.mjs`、`cloud/oauth-hardening.test.mjs` 与 `test/sandbox-recovery.test.mjs` 复查源码。

读者下一问：云端与本地工具作用域如何保持单一事实源？`cloud/index.mjs` 已移除历史 `agentdock_context` 与 `get_command` 兼容条目，云端与 `local/request-policy.mjs` 均统一引用 `BUILTIN_TOOL_SCOPES`（Docker 模式 10 项 + 可选原生模式 4 项进程/服务工具，共 14 项），未登记工具在本地二审即被拒绝。

## 剩余风险

- 宿主侧实现按操作系统双轨并存：Windows 走 `scripts/*.ps1`（PowerShell 5.1、DPAPI 与 `desktop-linux`），Linux/macOS 走 [宿主管理 CLI](../../scripts/host-cli.mjs) 与 `local/host-*.mjs` / `local/node-toolchains.mjs`；Linux 实机环境运行 `posix-host.test.mjs` 可验证本地密钥、权限链、UID 传递与守护进程启停，但依赖 Windows 或开启 `AGENTDOCK_DOCKER_TEST` 的用例及 macOS Keychain 实机仍须在对应宿主另行验收。
- 文档站同时引入 `repo-docs/` 页面并在独立专题页补充配置矩阵与演进决策，后续若调整工具上限、OAuth 作用域或端口策略，须同步更新[指南变更记录](../change-log.md)并复跑 `validate_repo_docs.py` 与 `docs:build`。

证据状态：除特别标注外，本页基于当前源码已确认。
