<!-- loomward · 请保留适用项并填写真实证据；不适用标记 N/A 并说明理由。 / Keep applicable items; explain N/A and unrun checks. -->

## 变更说明 / Summary

<!-- 为什么改、改了什么、关联 Issue；不要在公开 PR 中披露敏感漏洞或凭据。 -->

## 影响范围 / Impact

<!-- 受影响模块、兼容性、配置/数据/接口迁移、回滚方式；无影响请说明。 -->

## 验证 / Verification

| 检查或命令 / Check or command | 结果 / Result | 证据、环境或未运行原因 / Evidence or limitation |
| --- | --- | --- |
| | | |

## 项目专项检查 / Project-specific checks

- [ ] 内核分层、冻结机制与能力控制：检查不可替换机制槽、最小权限、策略闭锁及插件边界。
- [ ] 连接与审批：检查 OAuth、回环 Host/Origin/CSRF、IPv6、命令逐参审批、撤权、重放和不确定执行结果。
- [ ] 本机文件/进程/容器/凭据：检查符号链接及 Windows ReparsePoint、路径与权限、密钥脱敏、超时/清理；不得用生产凭据或真实敏感数据。
- [ ] 按范围记录 `pnpm run check`、`pnpm test`、`pnpm run layering` 及跨平台/真实宿主验证，区分模拟和实测。

## 通用检查 / Common checklist

- [ ] 变更与文档、配置、测试及实际行为一致；已列明兼容性、风险和未验证项。
- [ ] 遵循本仓库现行提交、署名、签名与分支要求；未绕过测试或安全门禁。
- [ ] 未引入凭据、个人敏感数据、未经授权的第三方素材；新增第三方内容已记录来源及有效许可。

## 贡献与授权 / Contribution and licensing

- [ ] 我拥有提交内容所需的授权权限，并按适用的原有许可证及贡献指南提供贡献。 / I have the necessary rights and submit under the applicable existing licenses and contribution policy.

<!-- 如涉及 AGPL 附加条款，请按 CONTRIBUTING.md 分别写明附加要求和第 9.5–9.6 款有条件附加许可的授权材料、范围；未声明不推定同意。此处不改变既有许可。 -->
附加条款授权（如适用）/ Additional terms (if applicable):

### 文档独立授权 / Separate documentation license

<!-- 仅适用于拟纳入统一文档站的原创文档表达。混合提交中请明确路径/范围，第三方材料和软件代码不在此确认范围内；无此类贡献请填写 N/A。 -->

- [ ] 对下列我有权授权、拟纳入官方文档站的原创文档内容，我在保留原有许可的同时另行授予 CC BY-SA 4.0 许可。 / For the original documentation listed below that I am authorized to license and that is intended for the official documentation site, I additionally grant a CC BY-SA 4.0 license without revoking existing grants.

授权路径及范围 / Covered paths and scope:
