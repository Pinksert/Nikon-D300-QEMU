# docs/ —— 项目文档总索引

本目录集中存放**跨阶段专题、强制规范、逐轮进展日志与历史归档**；日常工程交接与设备/指令专题在 [`../qemu-fr/docs/`](../qemu-fr/docs/README.md)，逐轮实测报告与工件在 [`../results/analysis/`](../results/analysis/README.md)。

## 活跃文档

| 文档 | 内容 | 状态 |
| --- | --- | --- |
| [`cf-fw-update-chain.md`](cf-fw-update-chain.md) | `B3000112.bin` CF 文件 I/O 与固件升级检测链（fs_* API、CF 卡检、升级 12 步、`0x17AC50` 整体运行、Flash/Spansion 全流程）；**附录 A** 为 `B3000112.bin` vs 官方 `B3000111.bin` 全量 Diff、CRC-16/XMODEM 审计、Code Cave A/B/C 活体命中与跨容量实测（原 `b3000112-diff-audit.md` 已合并入附录 A） | 活跃维护 |
| [`natural-boot-cf-trace.md`](natural-boot-cf-trace.md) | 零 `call-on-pc`、零手工改写 RAM 的自然启动到 CF 卡检握手、FAT32 挂载与 `tid=2`/`tid=21` 上电任务门控追踪 | 活跃 |
| [`d300-open-source-references.md`](d300-open-source-references.md) | 可完善本模拟器的外部开源项目汇总：三梯队分级、按缺口速查、已集成/已排除清单与一手手册依据 | 活跃维护 |
| [`ghidra-reconstruction.md`](ghidra-reconstruction.md) | 仓库外 `<WORKSPACE>/gh` 的 Ghidra 11.3.2 重建映射：FR 基址 `0x80000`/`0x40000`、11 个持久项目、函数表与模拟器地址锚点对照 | 工具参考 |
| [`progress-log.md`](progress-log.md) | **Round 289 起**活跃逐轮进展日志（只保留最近约 11–12 轮，当前 R291–R302 共 12 轮）；R27–170、R171–180、R181–222、R223–235、R236–249、R250–254、R255–259、R260、R261–262、R263、R264、R265–266、R267、R268–269、R270、R271、R272、R273、R274、R275、R276、R277、R278、R279、R280、R281、**R282**、**R283**、**R284**、**R285**、**R286**、**R287**、**R288**、**R289**、**R290** 原文归档至 `archive/progress-log-*.md`（见下表；当前状态以根目录 [`README.md`](../README.md) 为准） | 活跃维护 |
| [`DOCUMENTATION_GUIDE.md`](DOCUMENTATION_GUIDE.md) | **文档整理与精简规范**：活跃/归档分层、100 KB 上限、逐字迁出手法与定时任务每轮整理清单 | 强制规范 |
| [`UPLOAD_RULES.md`](UPLOAD_RULES.md) | **两条上传硬性规定全文**：规定 1 每次上传必须同步更新 README；规定 2 全仓禁止本地路径（含完整口径、替代写法、豁免与历史清理记录；原 `NO_LOCAL_PATHS.md` 已合并入本文件） | 强制规范 |
| [`03-frbox.md`](03-frbox.md) | frbox 0.34.0 全系统模拟器手册（纯 Python 历史实现、monitor/断点/快照/命令行；frbox 现仅作只读 Oracle，当前运行时为 QEMU `qemu-fr`） | 历史参考（Oracle） |
| `oracle.lock` | Oracle 只读锁：`emu/` 子树 tree hash，由 `scripts/check-oracle-frozen.sh` 维护 | 数据文件 |

## 历史归档

| 归档 | 内容 |
| --- | --- |
| [`archive/early-design-notes.md`](archive/early-design-notes.md) | 2026-12-29 合并的早期设计记录：EXPEED 串口排查（原 `expeed-blocker.md`）+ 双实现过渡计划（原 `transition-plan.md`），反映 2026-12-07/08 状态 |
| [`archive/build-historical.md`](archive/build-historical.md) | 根目录 `BUILD.md` 2026-12-24 整理前全文快照：早期 frbox 与 NikonEmulator 环境搭建、驱动与探针手册 |
| [`archive/known-issues-open-issue-details-r48-r136.md`](archive/known-issues-open-issue-details-r48-r136.md) | 根目录 `KNOWN_ISSUES.md` 2026-12-29 整理迁出的 §一.1 Round 48–136 逐轮记录与旧「最近提交」长记录（整理前原文快照，逐字保留、仅改写相对链接前缀） |
| [`archive/known-issues-round-log-r18-r65.md`](archive/known-issues-round-log-r18-r65.md) | 根目录 `KNOWN_ISSUES.md` 2026-12-27 整理迁出的逐轮取证明细（§A–§D：R17–R30 内联明细；§E：Round 28–65 补充记录，逐字保留） |
| [`archive/known-issues-round-log.md`](archive/known-issues-round-log.md) | 根目录 `KNOWN_ISSUES.md` 2026-12-24 整理前全文快照（含 Round 1–17 原始长记录、旧基线） |
| [`archive/known-issues-history.md`](archive/known-issues-history.md) | 根目录 `KNOWN_ISSUES.md` 整理前完整历史台账（KI#1–#422，NikonEmulator / frbox 时代，旧编号引用目标） |
| [`archive/known-issues-p1-chain-detail-r157-r264.md`](archive/known-issues-p1-chain-detail-r157-r264.md) | 2026-12-31 精简迁出的 `KNOWN_ISSUES.md` §一.1「断点总览链表」与「关键取证摘要（R157–R203）」（逐字保留，仅改写相对链接前缀） |
| [`archive/known-issues-p1-chain-detail-r266-r273.md`](archive/known-issues-p1-chain-detail-r266-r273.md) | 2026-12-31 Round 280 精简迁出的 `KNOWN_ISSUES.md` §一.1 R266–R273 逐轮段落（逐字保留，仅改写相对链接前缀） |
| [`archive/known-issues-p1-chain-detail-r274.md`](archive/known-issues-p1-chain-detail-r274.md) | 2027-01-01 Round 286 单轮整理迁出的 `KNOWN_ISSUES.md` §一.1 R274 逐轮段落（逐字保留，仅改写相对链接前缀） |
| [`archive/known-issues-p1-chain-detail-r275.md`](archive/known-issues-p1-chain-detail-r275.md) | 2027-01-01 Round 287 单轮整理迁出的 `KNOWN_ISSUES.md` §一.1 R275 逐轮段落（逐字保留，仅改写相对链接前缀） |
| [`archive/known-issues-p1-chain-detail-r276.md`](archive/known-issues-p1-chain-detail-r276.md) | 2027-01-01 Round 288 单轮整理迁出的 `KNOWN_ISSUES.md` §一.1 R276 逐轮段落（逐字保留，仅改写相对链接前缀） |
| [`archive/known-issues-p1-chain-detail-r277.md`](archive/known-issues-p1-chain-detail-r277.md) | 2027-01-01 Round 289 单轮整理迁出的 `KNOWN_ISSUES.md` §一.1 R277 逐轮段落（逐字保留，仅改写相对链接前缀） |
| [`archive/known-issues-p1-chain-detail-r278.md`](archive/known-issues-p1-chain-detail-r278.md) | 2027-01-01 Round 290 十轮整理迁出的 `KNOWN_ISSUES.md` §一.1 R278 逐轮段落（逐字保留，仅改写相对链接前缀） |
| [`archive/known-issues-p1-chain-detail-r279.md`](archive/known-issues-p1-chain-detail-r279.md) | 2027-01-01 Round 291 单轮整理迁出的 `KNOWN_ISSUES.md` §一.1 R279 逐轮段落（逐字保留，仅改写相对链接前缀） |
| [`archive/known-issues-p1-chain-detail-r280.md`](archive/known-issues-p1-chain-detail-r280.md) | 2027-01-01 Round 292 单轮整理迁出的 `KNOWN_ISSUES.md` §一.1 R280 逐轮段落（逐字保留，仅改写相对链接前缀） |
| [`archive/known-issues-p1-chain-detail-r281.md`](archive/known-issues-p1-chain-detail-r281.md) | 2027-01-01 Round 293 单轮整理迁出的 `KNOWN_ISSUES.md` §一.1 R281 逐轮段落（逐字保留，仅改写相对链接前缀） |
| [`archive/known-issues-p1-chain-detail-r282.md`](archive/known-issues-p1-chain-detail-r282.md) | 2027-01-01 Round 294 单轮整理迁出的 `KNOWN_ISSUES.md` §一.1 R282 逐轮段落（逐字保留，仅改写相对链接前缀） |
| [`archive/known-issues-p1-chain-detail-r283.md`](archive/known-issues-p1-chain-detail-r283.md) | 2027-01-01 Round 295 单轮整理迁出的 `KNOWN_ISSUES.md` §一.1 R283 逐轮段落（逐字保留，仅改写相对链接前缀） |
| [`archive/known-issues-p1-chain-detail-r284.md`](archive/known-issues-p1-chain-detail-r284.md) | 2027-01-01 Round 296 单轮整理迁出的 `KNOWN_ISSUES.md` §一.1 R284 逐轮段落（逐字保留，仅改写相对链接前缀） |
| [`archive/known-issues-p1-chain-detail-r285.md`](archive/known-issues-p1-chain-detail-r285.md) | 2027-01-01 Round 297 单轮整理迁出的 `KNOWN_ISSUES.md` §一.1 R285 逐轮段落（逐字保留，仅改写相对链接前缀） |
| [`archive/known-issues-p1-chain-detail-r286.md`](archive/known-issues-p1-chain-detail-r286.md) | 2027-01-01 Round 298 单轮整理迁出的 `KNOWN_ISSUES.md` §一.1 R286 逐轮段落（逐字保留，仅改写相对链接前缀） |
| [`archive/known-issues-p1-chain-detail-r287.md`](archive/known-issues-p1-chain-detail-r287.md) | 2027-01-01 Round 299 单轮整理迁出的 `KNOWN_ISSUES.md` §一.1 R287 逐轮段落（逐字保留，仅改写相对链接前缀） |
| [`archive/known-issues-p1-chain-detail-r288.md`](archive/known-issues-p1-chain-detail-r288.md) | 2027-01-01 Round 300 十轮整理迁出的 `KNOWN_ISSUES.md` §一.1 R288 逐轮段落（逐字保留，仅改写相对链接前缀） |
| [`archive/known-issues-p1-chain-detail-r289.md`](archive/known-issues-p1-chain-detail-r289.md) | 2027-01-01 Round 301 单轮整理迁出的 `KNOWN_ISSUES.md` §一.1 R289 逐轮段落（逐字保留，仅改写相对链接前缀） |
| [`archive/readme-milestones-2026-12-31.md`](archive/readme-milestones-2026-12-31.md) · [English](archive/readme-milestones-2026-12-31.en.md) | 2026-12-31 精简迁出的根 README「近期要点与里程碑」逐轮长条目与近期轮次速查表（逐字保留，仅改写相对链接前缀） |
| [`../qemu-fr/docs/archive/`](../qemu-fr/docs/archive/) | 2026-12-31 自 `qemu-fr/docs/` 迁出的两篇长文：`code-review-handover.md`（工程交接，2343 行）与 `realos-dispatch.md`（RealOS 调度追踪，9177 行） |
| [`archive/progress-log-r27-r170.md`](archive/progress-log-r27-r170.md) | `progress-log.md` 2026-12-30 迁出的 Round 2–170 逐轮进展原文（逐字保留，仅调整相对链接前缀并加归档头） |
| [`archive/progress-log-r171-r180.md`](archive/progress-log-r171-r180.md) | `progress-log.md` 2026-12-30 迁出的 Round 171–180 逐轮进展原文（逐字保留，仅调整相对链接前缀） |
| [`archive/progress-log-r181-r222.md`](archive/progress-log-r181-r222.md) | `progress-log.md` 2026-12-30 整理迁出的 Round 181–222 逐轮进展原文（含区间内构建基线锁定与 CI 里程碑段，逐字保留，仅调整相对链接前缀） |
| [`archive/progress-log-r223-r235.md`](archive/progress-log-r223-r235.md) | `progress-log.md` 2026-12-31 整理迁出的 Round 223–235 逐轮进展原文（含区间内代码审查与文档整理小节，逐字保留，仅调整相对链接前缀） |
| [`archive/progress-log-r236-r249.md`](archive/progress-log-r236-r249.md) | `progress-log.md` 于 R262 整理迁出的 Round 236–249 区间逐轮进展原文（含 R242/R241 原顺序，逐字保留，仅调整相对链接前缀并加归档头） |
| [`archive/progress-log-r250-r254.md`](archive/progress-log-r250-r254.md) | `progress-log.md` 2026-12-31 精简迁出的 Round 250–254 逐轮进展原文（逐字保留，仅调整相对链接前缀并加归档头） |
| [`archive/progress-log-r255-r259.md`](archive/progress-log-r255-r259.md) | `progress-log.md` 2026-12-31 精简迁出的 Round 255–259 逐轮进展原文（逐字保留，仅调整相对链接前缀并加归档头） |
| [`archive/progress-log-r260.md`](archive/progress-log-r260.md) | 2026-12-31 精简迁出的 `docs/progress-log.md` Round 260 原文（逐字保留） |
| [`archive/progress-log-r261-r262.md`](archive/progress-log-r261-r262.md) | 2026-12-31 精简迁出的 `docs/progress-log.md` Round 261–262 原文（逐字保留，仅调整相对链接前缀） |
| [`archive/progress-log-r263.md`](archive/progress-log-r263.md) | 2026-12-31 精简迁出的 `docs/progress-log.md` Round 263 原文（逐字保留） |
| [`archive/progress-log-r264.md`](archive/progress-log-r264.md) | 2026-12-31 精简迁出的 `docs/progress-log.md` Round 264 原文（逐字保留，相对链接前缀已调整） |
| [`archive/progress-log-r265-r266.md`](archive/progress-log-r265-r266.md) | 2026-12-31 精简迁出的 `docs/progress-log.md` Round 265–266 原文（逐字保留，相对链接前缀已调整） |
| [`archive/progress-log-r267.md`](archive/progress-log-r267.md) | 2026-12-31 精简迁出的 `docs/progress-log.md` Round 267 原文（逐字保留，相对链接前缀已调整） |
| [`archive/progress-log-r268-r269.md`](archive/progress-log-r268-r269.md) | 2026-12-31 Round 280 精简迁出的 `docs/progress-log.md` Round 268–269 原文（逐字保留，相对链接前缀已调整） |
| [`archive/progress-log-r270.md`](archive/progress-log-r270.md) | 2026-12-31 Round 282 单轮整理迁出的 `docs/progress-log.md` Round 270 原文（逐字保留，相对链接前缀已调整） |
| [`archive/progress-log-r271.md`](archive/progress-log-r271.md) | 2026-12-31 Round 283 单轮整理迁出的 `docs/progress-log.md` Round 271 原文（逐字保留，相对链接前缀已调整） |
| [`archive/progress-log-r272.md`](archive/progress-log-r272.md) | 2027-01-01 Round 284 单轮整理迁出的 `docs/progress-log.md` Round 272 原文（逐字保留，相对链接前缀已调整） |
| [`archive/progress-log-r273.md`](archive/progress-log-r273.md) | 2027-01-01 Round 285 单轮整理迁出的 `docs/progress-log.md` Round 273 原文（逐字保留，相对链接前缀已调整） |
| [`archive/progress-log-r274.md`](archive/progress-log-r274.md) | 2027-01-01 Round 286 单轮整理迁出的 `docs/progress-log.md` Round 274 原文（逐字保留，相对链接前缀已调整） |
| [`archive/progress-log-r275.md`](archive/progress-log-r275.md) | 2027-01-01 Round 287 单轮整理迁出的 `docs/progress-log.md` Round 275 原文（逐字保留，相对链接前缀已调整） |
| [`archive/progress-log-r276.md`](archive/progress-log-r276.md) | 2027-01-01 Round 288 单轮整理迁出的 `docs/progress-log.md` Round 276 原文（逐字保留，相对链接前缀已调整） |
| [`archive/progress-log-r277.md`](archive/progress-log-r277.md) | 2027-01-01 Round 289 单轮整理迁出的 `docs/progress-log.md` Round 277 原文（逐字保留，相对链接前缀已调整） |
| [`archive/progress-log-r278.md`](archive/progress-log-r278.md) | 2027-01-01 Round 290 十轮整理迁出的 `docs/progress-log.md` Round 278 原文（逐字保留，相对链接前缀已调整） |
| [`archive/progress-log-r279.md`](archive/progress-log-r279.md) | 2027-01-01 Round 291 单轮整理迁出的 `docs/progress-log.md` Round 279 原文（逐字保留，相对链接前缀已调整） |
| [`archive/progress-log-r280.md`](archive/progress-log-r280.md) | 2027-01-01 Round 292 单轮整理迁出的 `docs/progress-log.md` Round 280 原文（逐字保留，相对链接前缀已调整） |
| [`archive/progress-log-r281.md`](archive/progress-log-r281.md) | 2027-01-01 Round 293 单轮整理迁出的 `docs/progress-log.md` Round 281 原文（逐字保留，相对链接前缀已调整） |
| [`archive/progress-log-r282.md`](archive/progress-log-r282.md) | 2027-01-01 Round 294 单轮整理迁出的 `docs/progress-log.md` Round 282 原文（逐字保留，相对链接前缀已调整） |
| [`archive/progress-log-r283.md`](archive/progress-log-r283.md) | 2027-01-01 Round 295 单轮整理迁出的 `docs/progress-log.md` Round 283 原文（逐字保留，相对链接前缀已调整） |
| [`archive/progress-log-r284.md`](archive/progress-log-r284.md) | 2027-01-01 Round 296 单轮整理迁出的 `docs/progress-log.md` Round 284 原文（逐字保留，相对链接前缀已调整） |
| [`archive/progress-log-r285.md`](archive/progress-log-r285.md) | 2027-01-01 Round 297 单轮整理迁出的 `docs/progress-log.md` Round 285 原文（逐字保留，相对链接前缀已调整） |
| [`archive/progress-log-r286.md`](archive/progress-log-r286.md) | 2027-01-01 Round 298 单轮整理迁出的 `docs/progress-log.md` Round 286 原文（逐字保留，相对链接前缀已调整） |
| [`archive/progress-log-r287.md`](archive/progress-log-r287.md) | 2027-01-01 Round 299 单轮整理迁出的 `docs/progress-log.md` Round 287 原文（逐字保留，相对链接前缀已调整） |
| [`archive/progress-log-r288.md`](archive/progress-log-r288.md) | 2027-01-01 Round 300 十轮整理迁出的 `docs/progress-log.md` Round 288 原文（逐字保留，相对链接前缀已调整） |
| [`archive/progress-log-r289.md`](archive/progress-log-r289.md) | 2027-01-01 Round 301 单轮整理迁出的 `docs/progress-log.md` Round 289 原文（逐字保留，相对链接前缀已调整） |

## 相关入口

- 工程专题（显示控制器、EXPEED 链路、指令覆盖、设备验收、逐轮交接）：[`../qemu-fr/docs/`](../qemu-fr/docs/README.md)
- 专题报告 / 实测数据 / 屏幕画廊：[`../results/analysis/README.md`](../results/analysis/README.md)（完整逐轮报告表见 [`../results/analysis/round-index-r28-r198.md`](../results/analysis/round-index-r28-r198.md)、[`../results/analysis/round-index-r199-r222.md`](../results/analysis/round-index-r199-r222.md) 与 [`../results/analysis/round-index-r223-r253.md`](../results/analysis/round-index-r223-r253.md)、[`../results/analysis/round-index-r254-r269.md`](../results/analysis/round-index-r254-r269.md) 、[`../results/analysis/round-index-r270-r279.md`](../results/analysis/round-index-r270-r279.md) 、[`../results/analysis/round-index-r280.md`](../results/analysis/round-index-r280.md) 、[`../results/analysis/round-index-r281.md`](../results/analysis/round-index-r281.md) 、[`../results/analysis/round-index-r282.md`](../results/analysis/round-index-r282.md) 、[`../results/analysis/round-index-r283.md`](../results/analysis/round-index-r283.md) 、[`../results/analysis/round-index-r284.md`](../results/analysis/round-index-r284.md) 、[`../results/analysis/round-index-r285.md`](../results/analysis/round-index-r285.md) 、[`../results/analysis/round-index-r286.md`](../results/analysis/round-index-r286.md) 、[`../results/analysis/round-index-r287.md`](../results/analysis/round-index-r287.md)、[`../results/analysis/round-index-r288.md`](../results/analysis/round-index-r288.md) 、[`../results/analysis/round-index-r289.md`](../results/analysis/round-index-r289.md) 与 [`../results/analysis/round-index-r290.md`](../results/analysis/round-index-r290.md)）
- 仓库总览与当前状态：[`../README.md`](../README.md)
