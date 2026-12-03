# 公开只读控制台预览

[LoomWard 公开演示](https://loomward.cbnv.me/) 直接复用 `packages/console/web/console/` 的真实界面。浏览者可以切换页面、查看一个合成审批请求的参数、筛选审计记录及浏览 API 契约。固定的合成数据不代表实际设备状态；示例请求不会授权或执行。本机的会话、权限与服务管理仍由[真实操作主线](../walkthroughs/one-real-run.md)处理。

## 构建与边界

`build-public-preview.mjs` 使用现有 esbuild，仅在该构建里把控制台的 `packages/console/web/shared/client.mjs` 导入替换为 `packages/console/web/preview/client.mjs`；生产 `build:console` 不使用此替换。预览客户端只返回显式登记的内存示例。只有一个固定请求的参数查看可走只读的本地查找，其余写方法、未知路径和令牌设置均拒绝。界面仅开放导航、筛选、展开、主题与复制示例等操作，新的未知按钮默认禁用，密码及配置输入均不可编辑。

打包输入须精确匹配受审浏览器文件清单；产物不得包含 `fetch`、WebSocket 或 EventSource 运输。HTML 同时设置 `connect-src 'none'`、`form-action 'none'`、`worker-src 'none'` 等 CSP。示例、控件与 API 白名单是主要约束，CSP 提供浏览器防线。只有主题偏好可能保存到浏览器；禁用本地存储时仍可打开和切换主题。预览不会启动守护进程、Docker、宿主服务或第三方 MCP，也不包含用户快照、私有状态或凭据。

## 本地验证

安装锁定开发依赖后，输出选择仓库外尚不存在的目录：

```sh
node --test test/public-preview.test.mjs
node scripts/build-public-preview.mjs --out ../loomward-preview-check --test-build
pnpm exec playwright install chromium
node scripts/verify-public-preview.mjs --site ../loomward-preview-check --report ../loomward-preview-evidence
```

已有 Chromium 兼容浏览器时，验证脚本可用 `--browser /absolute/path/to/browser` 指定可执行文件。脚本实际遍历桌面、窄屏和禁存储三种场景下的八个页面，检查表单禁用、参数查看、内置响应示例、页面溢出以及意外网络/凭据 API 调用。证据目录保存报告与桌面、窄屏截图。测试构建明确标为 `testBuild: true`、`sourceCommit: null`，不得公开发布。

## 发布与回执

`.github/workflows/public-preview.yml` 在相关 `main` 源码、许可和工作流变更后自动运行，也接受手动只验收。构建任务仅有读取权限：按锁文件安装、运行语法与完整回归、从干净 checkout 构建公开产物，再跑真实浏览器验收。只有验证成功后，独立 Pages 作业获得部署权限并替换旧站；文档快照工作流继续独立向中央文档站发布。

正式 `demo-info.json` 包含精确 `sourceCommit`、公开 GitHub 源码入口、许可及逐文件字节数与 SHA-256。页面同时提供源码、许可与署名入口。旧文档的已知深链接保留到统一文档站的转入页；未知路径返回静态说明。上线验收应再运行 `node scripts/verify-public-preview.mjs --url https://loomward.cbnv.me/ --report ../loomward-live-evidence`，并核对回执 SHA 与被发布提交相同。源码测试或本地测试构建不等于已公开上线。

证据状态：除特别标注外，本页基于当前源码已确认。公开演示浏览器验证不代替本机安装、真实设备、Docker 或 OAuth 的端到端验收。
