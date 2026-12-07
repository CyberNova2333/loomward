# `@loomward/console`

LoomWard 的单源本机回环安全控制台组件（`executionBoundary: "in-process"`，仅监听 `127.0.0.1:18797` 等回环接口）：

- **单源统一控制台**：`unified-server.mjs` 与 `http-security.mjs` 在单一严格同源 CSP、Host/Origin 校验与 `X-LoomWard-Tab-Auth` / `X-LoomWard-CSRF` 标签页隔离认证下，统一承载 PassKey/WebAuthn（ML-DSA-65）与强密码认证、两步精确复核审批、能力总开关与单工具启停、只写插件密钥管理、第三方 MCP 配置与防泄漏围栏管理。
- **实时控制通道与面板聚合**：通过 `control-channel.mjs`（进程内事件总线与 POSIX `0600` `control.sock`）、`session-broker.mjs` 与 `panel-registry.mjs`（纯 JSON 声明式 `console:panel@1`）实时聚合各扩展只读状态面板并驱动零 CDN 离线构建前端（`web/console/` → `dist/`）。
- **状态抽取与安全边界**：状态快照与回环判定复用 `local/host-status.mjs`，认证与安全原语复用 `local/{webui-auth,webauthn,host-safety}.mjs`。
