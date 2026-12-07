# `@loomward/plugin-decisions`

人机协作决策台账、三轴状态治理与受控上下文导出插件（`executionBoundary: "out-of-process"`）。

- **整合来源**：`archive/agent-decisions-dashboard`（原独立仓库已双端归档至本仓库）。
- **设计定位**：托管或桥接本机回环决策台账服务，把按 `topic_scope` 过滤的只读上下文与受审批的台账写入封装为标准 `tool:provider@1` 工具，并在控制台提供状态卡片。

托管 Python 台账（`BaseHTTPRequestHandler` 纯 JSON 回环接口，无独立 HTML 看板页面）要求服务令牌才能读取议题、审计历史或执行一致性检查。匿名就绪检查仅返回服务状态，管理器使用随机挑战验证子进程身份。独立运行时可传入 `--read-only` 供本机回环只读查询。与其他账户共用主机时，使用托管模式隔离台账内容。

控制台摘要按当前议题范围统计总数，最多显示最近更新的十项。面板标记最近一次完整核查对应的修订版本。通过已审批的 `mcp__decisions__check_consistency` 可以重新核验 Markdown、SQLite 与元数据。
