# LoomWard · 织盾（原 AgentDock Bridge）人员署名、AI 工具、代码与资产许可综合清单

**标准文件名：** `ASSETS_LICENSES.md`  
**配套模板版本：** v1.6.7-r4  
**项目名称：** `LoomWard · 织盾`（前称 `AgentDock Bridge`）  
**开发、维护或联合推出主体：** `CyberNova`  
**上游仓库地址：** `https://github.com/CyberNova2333/agentdock-worker-remote`  
**所对应的仓库版本及发行物：** `main` 分支（更名为 LoomWard 并建立 Cordis 4 monorepo 骨架）  
**记录覆盖范围及尚未核实部分：** 已核实本仓库全部受 Git 跟踪的 monorepo 工作区源码（`packages/*`、`plugins/*`）、既有 Cloudflare Worker / 本地桥接 / 容器运行器源码（`cloud/`、`local/`、`container/`、`scripts/`）与 `docs-site/` 自托管字体及脚本，以及 `package.json` 依赖树（含 `cordis` 等均为 MIT / Apache-2.0 / ISC / BSD 等宽松许可，无 copyleft 冲突）。未核实范围：用户运行环境自备的 Docker 引擎、Cloudflare Workers 运行时及 `docs-site` 开发期工具链。  
**清单最后更新日期：** `2026-12-03`<br>
**配套附加条款：** [中文完整文本](./LICENSE-ADDITIONAL_TERMS-zh-CN.md)；[英文参考译文](./LICENSE-ADDITIONAL_TERMS-en.md)；[工程实施指南](./IMPLEMENTATION-GUIDE.zh-en.md)

> **填写状态：本清单已依据本仓库实际文件、Git 提交历史与各上游/字体原始许可文本核实填写。** 四个分区的排列与配套附加条款 v1.6.7-r4 第 3.2、7.1 款一致；本清单如实记录已核实范围与未覆盖范围，不扩大或缩减任何上游有效许可证授予的权利，也不以列名方式向第三方材料追加限制。

**法律效力与载体说明**

1. 本清单记录事实及授权依据，不由登记、标签、Git 字段或 `meta.json` 自行产生版权、转让、代表权限或同意；真实声明的效力与覆盖范围依附加条款第 1.2、1.7—1.9 款判断。
2. 下游可依第 3.7 款改用其他合规载体，无须沿用本文件格式或工作流。与实际采用材料有关、依法或依有效许可应保留的版权、许可、免责、`NOTICE` 和合理署名，仍须按该依据保留；原许可要求完整文本或特定位置、方式的，链接和摘要不能代替。纯工具记录、一般致谢和审计字段的边界见第 3.5—3.6 款。
3. 仓库内既有的 `AUTHORS`、`NOTICE`、`COPYING`、`LICENSE`、`LICENSE.TXT`、`THIRD_PARTY.md`、`THIRD_PARTY_NOTICES.md`、`UPSTREAM.md`、`licenses/` 及 `LICENSES/` 等文件继续原样保留并在此索引；不因采用本清单而删减应保留原文。

工程实践参考见 `IMPLEMENTATION-GUIDE.zh-en.md`（非规范性指南，不增设许可条件）。

**状态标签说明**

| 中文标签 | 英文等效标签 | 记录对象及效力边界 |
| --- | --- | --- |
| `[附加条款：已明确同意]` | `[Additional terms: Express agreement recorded]` | 记录可核实的实际权利人或其有效授权代表就特定材料、条款及版本作出的明确同意。须分别核实附加要求和第 9.5—9.6 款附加许可的覆盖范围；同意其中一项不自动证明同意另一项。 |
| `[附加条款：未发表意见]` | `[Additional terms: No recorded position]` | 本项目现有记录尚无该主体对相关材料适用相应条款的可核实明确意见。不表示拒绝、曾被单独征询、放弃权利或在其他场合从未表达意见；原有效许可、既有附加条款或例外仍依实际内容适用。 |
| `[附加条款：不适用（遵循原上游许可证）]` | `[Additional terms: Not applicable (original upstream license governs)]` | 用于第三分区的原上游及第三方材料，说明列名不使其纳入本项目新增附加要求，也不代表其权利人授予本项目第 9.5 款豁免。适用的原许可及组合义务仍须履行。 |

## 一、本项目人类作者与贡献者 (Project Human Authors & Contributors)

依据当前可核实的 Git 历史、仓库权利记录与 `meta.json`，分别记录本项目维护者、原作者与上游历史贡献者的真实角色。`Author`、`Committer`、`Co-authored-by` 与版权持有人并不当然相同。

### 1.1 主体、角色与贡献记录

| 记录编号 | 姓名、笔名或组织名称及真实角色 | Git 或平台账户关联 | 实际贡献及材料范围 | 提交、PR 或其他事实依据 | 附加条款意见状态及授权记录编号 |
| --- | --- | --- | --- | --- | --- |
| `P-01` | CyberNova（项目维护者、原作者、版权持有人、许可人；Git 角色：Committer, Author） | `https://github.com/CyberNova2333` / `295488275+CyberNova2333@users.noreply.github.com` | 本仓库由 CyberNova 原创编写的全部代码、脚本、测试与文档（全部已跟踪提交至当前版本） | 本仓库 Git 完整提交历史（至 `6d63386`）及根目录 `meta.json` | `[附加条款：已明确同意]`（见 `AUTH-01`） |
| `P-02` | Antigravity（Git 贡献者；Git 角色：Co-authored-by） | `antigravity@google.com` | 见本仓库 Git 提交历史（待维护者核实具体材料与权属范围） | 本仓库 Git 提交历史（自动检测新增） | `[附加条款：未发表意见]`（见 `AUTH-02`） |

### 1.2 授权事实与范围索引

下表严格分别记录“附加要求的覆盖范围”与“第 9.5—9.6 款附加许可的覆盖范围”；同意其中一项不自动推定同意另一项，且任何声明均仅及于声明人享有合法权限的材料范围。

| 授权记录编号及关联主体 | 实际声明主体与代表权限依据 | 材料、提交及版本范围 | 附加要求的覆盖范围 | 第 9.5—9.6 款附加许可的覆盖范围 | 声明、有效许可或证明依据 |
| --- | --- | --- | --- | --- | --- |
| `AUTH-01`；`P-01` | CyberNova（本人，对其原创受版权保护材料享有完整版权与许可权限） | 本仓库由 CyberNova 原创编写的全部代码、脚本、测试与文档（全部已跟踪提交至当前版本）（至当前提交 `6d63386` 及后续由本人提交并标明适用的版本） | 已明确同意适用 `LICENSE-ADDITIONAL_TERMS-zh-CN.md` **v1.6.7-r4** 全部附加要求（第 7(b)/(c)/(d) 条） | 已明确授权适用 `LICENSE-ADDITIONAL_TERMS-zh-CN.md` **v1.6.7-r4** 第 9.5—9.6 款有条件的附加许可豁免（仅限于本人享有权利的原创部分，不代第三人授予） | 仓库根目录 `meta.json`（`additionalTermsConsent.CyberNova = true`）及仓库公开发布记录 |
| `AUTH-02`；`P-02` | Antigravity（尚未核实实际声明主体与代表权限） | 见本仓库 Git 历史中对应提交（待核实） | 未覆盖（尚无可核实明确同意；自动化工作流不代授同意） | 未覆盖（尚无可核实明确授权；不得由提交记录推定） | 尚无可核实明确意见；依 v1.6.7-r4 第 1.7—1.9 款保留原基础许可边界 |

### 1.3 应保留的项目材料声明

| 对应材料或主体编号 | 应保留的具体版权、许可或合理署名内容及依据 | 实际承载文件或界面 | 适用范围与允许的调整方式 |
| --- | --- | --- | --- |
| `P-01` | GNU AGPLv3 完整原文、附加条款 v1.6.7-r4、合理署名与项目来源声明（依据 AGPLv3 第 4–7 条及附加条款第三条） | `LICENSE`、`LICENSE-ADDITIONAL_TERMS-zh-CN.md`、`LICENSE-ADDITIONAL_TERMS-en.md`、`ASSETS_LICENSES.md` 及各原创源文件 SPDX 头 | 适用于本项目第一方 AGPLv3 适用材料；下游可依附加条款第 3.7 款改用等效合规载体 |

## 二、AI Agent 与自动化辅助工具 (AI Agents & Automated Assistants)

本分区记录工程中实际使用的 AI 辅助工具和相关技术账户。依据附加条款第 1.4、1.8 款，本分区不将工具、模型或机器人账户视为独立的版权许可授权主体，也不对工具本身赋予附加条款同意状态。

| 工具记录编号及工具类别或名称 | 技术账户、机器人或环境标识 | 经核实的使用、控制或提交上下文 | 辅助范围及相关提交或材料 | 实际主体或组件记录关联 | 核实情况与必要说明 |
| --- | --- | --- | --- | --- | --- |
| `T-01`；gemini-code-assist（AI 编程辅助工具） | `200291788+gemini-code-assist@users.noreply.github.com`（https://github.com/apps/gemini-code-assist） | 在人类维护者（`P-01` CyberNova）指令、审阅与提交操作下参与工程辅助（Git 字段角色：Co-authored-by） | 代码草拟、重构、文档整理、测试编写与代码审查辅助（以 Git 历史 `Co-authored-by` / 工具记录为准） | `P-01`（工具本身非版权许可授权主体） | 已核实 Git 历史中存在该工具签名记录；工具及技术账户本身不标注附加条款同意状态，权属与许可依附加条款第 1.4、1.8 款按实际人类权利人及有效许可判断 |
| `T-02`；ChatGPT（AI 编程辅助工具） | `noreply@openai.com` | 在人类维护者指令、审阅与提交操作下参与工程辅助（Git 字段角色：Co-authored-by） | 见本仓库 Git 提交历史 `Co-authored-by` / 工具记录 | 待关联实际人类主体（工具本身非版权许可授权主体） | 由工作流自 Git 历史自动登记；工具本身不标注附加条款同意状态，依 v1.6.7-r4 第 1.4、1.8 款处理 |
| `T-03`；DeepSeek（AI 编程辅助工具） | `noreply@deepseek.com` | 在人类维护者指令、审阅与提交操作下参与工程辅助（Git 字段角色：Co-authored-by） | 见本仓库 Git 提交历史 `Co-authored-by` / 工具记录 | 待关联实际人类主体（工具本身非版权许可授权主体） | 由工作流自 Git 历史自动登记；工具本身不标注附加条款同意状态，依 v1.6.7-r4 第 1.4、1.8 款处理 |
| `T-04`；GLM（AI 编程辅助工具） | `noreply@z.ai` | 在人类维护者指令、审阅与提交操作下参与工程辅助（Git 字段角色：Co-authored-by） | 见本仓库 Git 提交历史 `Co-authored-by` / 工具记录 | `P-01`（工具本身非版权许可授权主体） | 已核实 Git 历史中存在该工具签名记录；工具本身不标注附加条款同意状态，依 v1.6.7-r4 第 1.4、1.8 款处理 |
| `T-05`；Claude（AI 编程辅助工具） | `noreply@anthropic.com` | 在人类维护者指令、审阅与提交操作下参与工程辅助（Git 字段角色：Co-authored-by） | 见本仓库 Git 提交历史 `Co-authored-by` / 工具记录 | 待关联实际人类主体（工具本身非版权许可授权主体） | 由工作流自 Git 历史自动登记；工具本身不标注附加条款同意状态，依 v1.6.7-r4 第 1.4、1.8 款处理 |

## 三、上游基线、依赖与第三方代码组件（含原始作者与贡献者） (Upstream Baselines, Dependencies & Third-Party Code Components)

本分区登记本仓库实际引入、分叉、快照化、内嵌或作为关键依赖使用的上游与第三方代码组件。组件未出现在 Git 提交历史中，不减少其权利人已有权利或应保留声明。

### 3.1 代码组件与原始作者主清单

| 组件编号及名称 | 类型与实际引入方式 | 仓库位置、发行物位置或调用关系 | 上游来源及所采用版本、提交或归档标识 | 原始作者、版权持有人及相关贡献署名出处 | 实际核实范围与备注 |
| --- | --- | --- | --- | --- | --- |
| `C-01`；Anime.js 4.5.0 | 第三方内嵌脚本（静态复制） | `docs-site/.vitepress/theme/vendor/animejs/` | https://github.com/juliangarnier/anime（v4.5.0） | Julian Garnier（`Copyright (c) 2025 Julian Garnier`） | 已核实仓内随附 MIT 许可原文与静态脚本文件；未修改上游逻辑 |
| `C-02`；Playwright 及 playwright-core 1.65.1 | 锁定开发依赖，仅用于真实浏览器验收 | `package.json`、`pnpm-lock.yaml`；`scripts/verify-public-preview.mjs` | https://github.com/microsoft/playwright（1.65.1） | Microsoft Corporation 及上游贡献者，见依赖包 LICENSE、NOTICE 与 ThirdPartyNotices.txt | 不进入公开浏览器包或静态演示；仅在开发机与 CI 测试进程使用 |

### 3.2 原始许可、本地修改与组合边界

| 组件编号 | 原始部分的有效许可证及完整文本位置 | 本地新增或修改部分及其有效授权 | 构建、链接或交互方式与适用边界 | 原始材料的附加条款状态 |
| --- | --- | --- | --- | --- |
| `C-01` | MIT（`docs-site/.vitepress/theme/vendor/animejs/LICENSE.md`） | 无本地源码修改（原样静态内嵌） | 作为独立前端／文档站动效库静态分发，与 AGPL-3.0-only 兼容 | [附加条款：不适用（遵循原上游许可证）] |
| `C-02` | Apache-2.0；安装依赖后的 `node_modules/playwright/LICENSE`、`NOTICE`、`ThirdPartyNotices.txt`，以及 playwright-core 对应声明 | 无上游源码修改 | 仅测试工具，不静态链接或复制到公开演示；浏览器及其第三方声明随各自发行物保留 | [附加条款：不适用（遵循原上游许可证）] |

### 3.3 需保留的许可、NOTICE 与版权声明索引

| 组件编号 | 声明类别及原始出处 | 实际随附或提供位置 | 原许可要求保留的内容和适用范围 | 载体安排说明 |
| --- | --- | --- | --- | --- |
| `C-01` | MIT 版权与许可声明 | `docs-site/.vitepress/theme/vendor/animejs/LICENSE.md` | 随源代码及静态站点分发保留原版权声明与 MIT 许可全文 | 随仓提供完整 `LICENSE.md` / `animejs-MIT.txt` 文本文件 |

## 四、独立美术、字体与项目标识资产 (Independent Artwork, Fonts & Project Identifier Assets)

本分区登记可独立识别的美术图形、Logo、图标、字体及其他静态资产，依附加条款第 7.6—7.8 款及第八条区分许可与使用边界。

### 4.1 资产、来源与许可清单

| 资产编号、名称及类别 | 实际文件、来源与所采用版本 | 作者、版权持有人及可核实依据 | 实际有效许可证或具体授权及完整文本位置 | 是否为项目标识、随包方式及替换情况 | 适用范围、修改与尚待核实事项 |
| --- | --- | --- | --- | --- | --- |
| `A-01`；IBM Plex Sans（文档站自托管字体） | `docs-site/.vitepress/theme/fonts/ibm-plex-sans-latin-*.woff2`；来源：IBM Plex Sans | IBM Corp.（见同目录 `IBM-Plex-Sans-LICENSE.txt`） | SIL Open Font License 1.1（`docs-site/.vitepress/theme/fonts/IBM-Plex-Sans-LICENSE.txt`） | 否（非项目标识）；随 `docs-site` 构建静态分发；可由下游自由替换 | 按 SIL OFL 1.1 随文档站构建与浏览分发；未修改字形 |
| `A-02`；JetBrains Mono（文档站自托管字体） | `docs-site/.vitepress/theme/fonts/jetbrains-mono-latin-500-normal.woff2`；来源：JetBrains Mono | The JetBrains Mono Project Authors（见同目录 `LICENSE-jetbrains-mono.txt`） | SIL Open Font License 1.1（`docs-site/.vitepress/theme/fonts/LICENSE-jetbrains-mono.txt`） | 否（非项目标识）；随 `docs-site` 构建静态分发；可由下游自由替换 | 按 SIL OFL 1.1 随文档站代码块渲染使用；未修改字形 |
| `A-03`；LoomWard Woven Shield 主图形徽标（PNG 母版及文档站派生尺寸） | `assets/loomward-brand.png` 及派生 `docs-site/public/brand/{icon,icon-256,icon-32}.png`；基于 AI 辅助草图去底与抗锯齿重构 | CyberNova2333（项目原创提示词与后期重构定稿；`assets/README.md`） | 暂按项目主许可证 GNU AGPLv3 及附加条款第八条管理；后续如需独立标识条款将同步更新本表 | 是（项目主标识）；随源码与 `docs-site` 静态分发；下游分支应遵循反冒充约束按附加条款第八条替换或声明区别 | 深海黑曜石与钴蓝/亮青交织盾徽；仅作本项目官方标识与文档/控制台展示 |
| `A-04`；LoomWard 矢量盾徽图标 | `assets/loomward-icon.svg`、`docs-site/public/brand/loomward-icon.svg`、`packages/console/` 同源 SVG；本项目原创绘制 | CyberNova2333 | GNU AGPLv3 及附加条款第八条 | 是（项目标识）；随 `docs-site`、Console 与仓库资产分发；改作或衍生分发须依第八条去标或区别署名 | 面向高分屏与控制台顶栏的矢量几何版本 |
| `A-05`；LoomWard 横幅徽标锁合（SVG Wordmark） | `assets/loomward-logo.svg`；本项目原创排版 | CyberNova2333 | GNU AGPLv3 及附加条款第八条 | 是（项目标识）；用于 `README.md` / `README.en.md` 项目页头展示 | 与 `loomward-icon.svg` 同源色板；未引入第三方付费字体 |

### 4.2 字体与其他资产的专门条件记录

以下版权声明与保留字体名称（RFN）均**逐字核对自本仓库实际随附的许可原文文件**，不从品牌名或文件名推定。

| 资产编号 | 实际保留的版权、许可及署名资料 | 保留字体名称或其他专门条件 | 本地修改及其许可要求 | 实际提供或展示方式 |
| --- | --- | --- | --- | --- |
| `A-01` | `Copyright 2019 IBM Corp. All rights reserved. IBMPlexSans-Italic[wdth,wght].ttf: Copyright 2019 IBM Corp. All rights reserved.`；全文见 `docs-site/.vitepress/theme/fonts/IBM-Plex-Sans-LICENSE.txt` | 未声明保留字体名称（无 RFN）；不得单独售卖字体文件本身，衍生字体须续用 SIL OFL 1.1 | 无本地字形修改（仅原样自托管 WOFF2） | 随源码仓库与 `docs-site` 主题字体目录同目录保留完整 OFL-1.1 原文 |
| `A-02` | `Copyright 2020 The JetBrains Mono Project Authors (https://github.com/JetBrains/JetBrainsMono) JetBrainsMono-Italic[wght].ttf: Copyright 2020 The JetBrains Mono Project Authors (https://github.com/JetBrains/JetBrainsMono)`；全文见 `docs-site/.vitepress/theme/fonts/LICENSE-jetbrains-mono.txt` | 未声明保留字体名称（无 RFN）；不得单独售卖字体文件本身，衍生字体须续用 SIL OFL 1.1 | 无本地字形修改（仅原样自托管 WOFF2） | 随源码仓库与 `docs-site` 主题字体目录同目录保留完整 OFL-1.1 原文 |

### 4.3 项目标识与既有许可边界

本仓库随附独立项目图形标识资产（`A-03` 至 `A-05`，详见 `assets/README.md`），项目名称 `LoomWard · 织盾`（前称 `AgentDock Bridge`）及上述图形徽标依附加条款第五条与第八条规范真实来源陈述与反冒充边界，不主张注册商标权。

引用附加条款第八条（含第 8.2 款）时，完整保留资产独立性、实际权利人授权、可替换性、许可相容性及不追溯收回既有版本有效授权（第 7.8、9.3 款）等全部前提条件，不单独摘录或扩大限制。

### 文档独立许可记录 / Documentation licensing record

- **材料与边界 / Materials and scope**：`docs-site/` 中实际纳入官方文档站的原创文档表达（含由 `docs/`、`repo-docs/` 等来源引入的原创正文，以及其编译后的等同表达）；仅限权利人明确授权的内容，不按目录整体改授。软件代码及代码示例、构建脚本、配置、主题组件、第三方材料、字体及项目标识等继续依各自适用许可。
- **授权主体与依据 / Licensor and basis**：CyberNova 对其享有相应许可权的原创文档作出本独立授权；未来贡献以可核实的实际授权记录为准。
- **许可证 / License**：保留原有效许可；另行授予非排他性的 [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) 授权。该授权不撤销、替代或限制此前已经有效授予的任何许可，不修改 AGPLv3 附加条款。
- **发布边界 / Publication**：统一文档站计划发布于 https://docs.cbnv.me/loomward/；文档源码仍在本项目维护，中央仓库仅聚合经批准的编译产物。本记录不表示全部产物已完成第三方许可核验或上线。

---

本清单记录事实与许可索引，不增设原有效许可证未规定的条件，也不要求下游沿用相同文件名、分区或自动化工作流；下游载体调整依附加条款第 3.7 款处理。
