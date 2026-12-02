# `@loomward/sandbox`

LoomWard 的内置 MCP 工具提供程序。安装默认选择 Docker，显式选择 `native` 时加载宿主原生运行时。

- 默认 Docker 模式挂载一个工作区，在一次性 Linux 容器内执行文件与命令操作，并检查 20 秒租约和容器清理结果。
- 原生模式由 `local/native-runtime.mjs` 和 `local/native-services.mjs` 提供多个登记目录的文件操作、进程列表，以及登记服务的状态查询和启停。通用命令执行仅在 Docker 模式提供。
- 两种模式均通过本机能力开关、逐参批准和文件路径检查。Windows 会在替换文件前核查自定义 NTFS ACL。
- **迁移来源**：根目录 `container/` 与 `local/{sandbox,tools,file-safety,windows-acl,docker-query}.mjs`（完整历史归档于 `archive/agentdock-worker-remote`）。
