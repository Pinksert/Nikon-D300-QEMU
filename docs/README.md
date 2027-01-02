# docs/ —— 项目文档总索引

本目录集中存放**跨阶段专题、强制规范、逐轮进展日志与历史归档**；日常工程交接与设备/指令专题在 [`../qemu-fr/docs/`](../qemu-fr/docs/README.md)，逐轮实测报告与工件在 [`../results/analysis/`](../results/analysis/README.md)。

## 活跃文档

| 文档 | 内容 | 状态 |
| --- | --- | --- |
| [`cf-fw-update-chain.md`](cf-fw-update-chain.md) | `B3000112.bin` CF 文件 I/O 与固件升级检测链（fs_* API、CF 卡检、升级 12 步、`0x17AC50` 整体运行、Flash/Spansion 全流程）；**附录 A** 为 `B3000112.bin` vs 官方 `B3000111.bin` 全量 Diff、CRC-16/XMODEM 审计、Code Cave A/B/C 活体命中与跨容量实测（原 `b3000112-diff-audit.md` 已合并入附录 A） | 活跃维护 |
| [`natural-boot-cf-trace.md`](natural-boot-cf-trace.md) | 零 `call-on-pc`、零手工改写 RAM 的自然启动到 CF 卡检握手、FAT32 挂载与 `tid=2`/`tid=21` 上电任务门控追踪 | 活跃 |
| [`d300-open-source-references.md`](d300-open-source-references.md) | 可完善本模拟器的外部开源项目汇总：三梯队分级、按缺口速查、已集成/已排除清单与一手手册依据 | 活跃维护 |
| [`ghidra-reconstruction.md`](ghidra-reconstruction.md) | 仓库外 `<WORKSPACE>/gh` 的 Ghidra 11.3.2 重建映射：FR 基址 `0x80000`/`0x40000`、11 个持久项目、函数表与模拟器地址锚点对照 | 工具参考 |
| [`progress-log.md`](progress-log.md) | **12 轮滑窗**活跃逐轮进展日志（当前 R318–R329 共 12 轮）；R2–R317 原文归档至 `archive/progress-log-*.md`（见下方历史归档；当前状态以根目录 [`README.md`](../README.md) 为准） | 活跃维护 |
| [`DOCUMENTATION_GUIDE.md`](DOCUMENTATION_GUIDE.md) | **文档整理与精简规范**：活跃/归档分层、100 KB 上限、逐字迁出手法与定时任务每轮整理清单（历史整理记录见 [`archive/documentation-cleanup-log-2026-2027.md`](archive/documentation-cleanup-log-2026-2027.md)） | 强制规范 |
| [`UPLOAD_RULES.md`](UPLOAD_RULES.md) | **两条上传硬性规定全文**：规定 1 每次上传必须同步更新 README；规定 2 全仓禁止本地路径（含完整口径、替代写法、豁免与历史清理记录；原 `NO_LOCAL_PATHS.md` 已合并入本文件） | 强制规范 |
| [`03-frbox.md`](03-frbox.md) | frbox 0.34.0 全系统模拟器手册（纯 Python 历史实现、monitor/断点/快照/命令行；frbox 现仅作只读 Oracle，当前运行时为 QEMU `qemu-fr`） | 历史参考（Oracle） |
| `oracle.lock` | Oracle 只读锁：`emu/` 子树 tree hash，由 `scripts/check-oracle-frozen.sh` 维护 | 数据文件 |

## 历史归档

> 2027-01-01 整理：下表按类别归并重复的逐轮归档行；所有归档文件链接保持不变，原文均逐字保留（仅改写相对链接前缀并加归档头）。

**早期与规范快照**：
- [`archive/early-design-notes.md`](archive/early-design-notes.md)：早期设计记录（EXPEED 串口排查 + 双实现过渡计划，2026-12-07/08 状态）
- [`archive/build-historical.md`](archive/build-historical.md)：2026-12-24 整理前 `BUILD.md` 全文快照（frbox / NikonEmulator 环境搭建与探针手册）
- [`archive/readme-milestones-2026-12-31.md`](archive/readme-milestones-2026-12-31.md) · [English](archive/readme-milestones-2026-12-31.en.md)：2026-12-31 根 README 迁出的里程碑长条目与近期轮次速查表
- [`../qemu-fr/docs/archive/`](../qemu-fr/docs/archive/)：2026-12-31 迁出的 `code-review-handover.md`（2343 行）与 `realos-dispatch.md`（9177 行）

**KNOWN_ISSUES 逐轮归档**：
- 早期与历史台账：[`archive/known-issues-round-log-r18-r65.md`](archive/known-issues-round-log-r18-r65.md)（R17–R65 内联明细与补充记录）、[`archive/known-issues-round-log.md`](archive/known-issues-round-log.md)（2026-12-24 前全文，R1–R17）、[`archive/known-issues-history.md`](archive/known-issues-history.md)（KI#1–#422 历史台账）
- 长段与区间归档：[`archive/known-issues-open-issue-details-r48-r136.md`](archive/known-issues-open-issue-details-r48-r136.md)（R48–R136 及旧「最近提交」）、[`archive/known-issues-p1-chain-detail-r157-r264.md`](archive/known-issues-p1-chain-detail-r157-r264.md)（R157–R264 断点总览链表与关键取证摘要）、[`archive/known-issues-p1-chain-detail-r266-r273.md`](archive/known-issues-p1-chain-detail-r266-r273.md)（R266–R273 逐轮段落）
- R274–R325 单轮归档（原文逐字迁出）：[`r274`](archive/known-issues-p1-chain-detail-r274.md)、[`r275`](archive/known-issues-p1-chain-detail-r275.md)、[`r276`](archive/known-issues-p1-chain-detail-r276.md)、[`r277`](archive/known-issues-p1-chain-detail-r277.md)、[`r278`](archive/known-issues-p1-chain-detail-r278.md)、[`r279`](archive/known-issues-p1-chain-detail-r279.md)、[`r280`](archive/known-issues-p1-chain-detail-r280.md)、[`r281`](archive/known-issues-p1-chain-detail-r281.md)、[`r282`](archive/known-issues-p1-chain-detail-r282.md)、[`r283`](archive/known-issues-p1-chain-detail-r283.md)、[`r284`](archive/known-issues-p1-chain-detail-r284.md)、[`r285`](archive/known-issues-p1-chain-detail-r285.md)、[`r286`](archive/known-issues-p1-chain-detail-r286.md)、[`r287`](archive/known-issues-p1-chain-detail-r287.md)、[`r288`](archive/known-issues-p1-chain-detail-r288.md)、[`r289`](archive/known-issues-p1-chain-detail-r289.md)、[`r290`](archive/known-issues-p1-chain-detail-r290.md)、[`r291`](archive/known-issues-p1-chain-detail-r291.md)、[`r292`](archive/known-issues-p1-chain-detail-r292.md)、[`r293`](archive/known-issues-p1-chain-detail-r293.md)、[`r294`](archive/known-issues-p1-chain-detail-r294.md)、[`r295`](archive/known-issues-p1-chain-detail-r295.md)、[`r296`](archive/known-issues-p1-chain-detail-r296.md)、[`r297-r304`](archive/known-issues-p1-chain-detail-r297-r304.md)、[`r305`](archive/known-issues-p1-chain-detail-r305.md)、[`r306`](archive/known-issues-p1-chain-detail-r306.md)、[`r307`](archive/known-issues-p1-chain-detail-r307.md)、[`r308`](archive/known-issues-p1-chain-detail-r308.md)、[`r309`](archive/known-issues-p1-chain-detail-r309.md)、[`r310`](archive/known-issues-p1-chain-detail-r310.md)、[`r311`](archive/known-issues-p1-chain-detail-r311.md)、[`r312`](archive/known-issues-p1-chain-detail-r312.md)、[`r313`](archive/known-issues-p1-chain-detail-r313.md)、[`r314`](archive/known-issues-p1-chain-detail-r314.md)、[`r315`](archive/known-issues-p1-chain-detail-r315.md)、[`r316`](archive/known-issues-p1-chain-detail-r316.md)、[`r317`](archive/known-issues-p1-chain-detail-r317.md)、[`r318`](archive/known-issues-p1-chain-detail-r318.md)、[`r319`](archive/known-issues-p1-chain-detail-r319.md)、[`r320`](archive/known-issues-p1-chain-detail-r320.md)、[`r321`](archive/known-issues-p1-chain-detail-r321.md)、[`r322`](archive/known-issues-p1-chain-detail-r322.md)、[`r323`](archive/known-issues-p1-chain-detail-r323.md)、[`r324`](archive/known-issues-p1-chain-detail-r324.md)、[`r325`](archive/known-issues-p1-chain-detail-r325.md)

**progress-log 逐轮归档**：
- R2–R169 区间归档：[`r27-r170`](archive/progress-log-r27-r170.md)、[`r171-r180`](archive/progress-log-r171-r180.md)、[`r181-r222`](archive/progress-log-r181-r222.md)（含构建基线锁定与 CI 里程碑）、[`r223-r235`](archive/progress-log-r223-r235.md)、[`r236-r249`](archive/progress-log-r236-r249.md)、[`r250-r254`](archive/progress-log-r250-r254.md)、[`r255-r259`](archive/progress-log-r255-r259.md)、[`r260`](archive/progress-log-r260.md)、[`r261-r262`](archive/progress-log-r261-r262.md)、[`r263`](archive/progress-log-r263.md)、[`r264`](archive/progress-log-r264.md)、[`r265-r266`](archive/progress-log-r265-r266.md)、[`r267`](archive/progress-log-r267.md)、[`r268-r269`](archive/progress-log-r268-r269.md)
- R270–R317 单轮归档：[`r270`](archive/progress-log-r270.md)、[`r271`](archive/progress-log-r271.md)、[`r272`](archive/progress-log-r272.md)、[`r273`](archive/progress-log-r273.md)、[`r274`](archive/progress-log-r274.md)、[`r275`](archive/progress-log-r275.md)、[`r276`](archive/progress-log-r276.md)、[`r277`](archive/progress-log-r277.md)、[`r278`](archive/progress-log-r278.md)、[`r279`](archive/progress-log-r279.md)、[`r280`](archive/progress-log-r280.md)、[`r281`](archive/progress-log-r281.md)、[`r282`](archive/progress-log-r282.md)、[`r283`](archive/progress-log-r283.md)、[`r284`](archive/progress-log-r284.md)、[`r285`](archive/progress-log-r285.md)、[`r286`](archive/progress-log-r286.md)、[`r287`](archive/progress-log-r287.md)、[`r288`](archive/progress-log-r288.md)、[`r289`](archive/progress-log-r289.md)、[`r290`](archive/progress-log-r290.md)、[`r291`](archive/progress-log-r291.md)、[`r292`](archive/progress-log-r292.md)、[`r293`](archive/progress-log-r293.md)、[`r294`](archive/progress-log-r294.md)、[`r295`](archive/progress-log-r295.md) · [`r296`](archive/progress-log-r296.md) · [`r297`](archive/progress-log-r297.md) · [`r298`](archive/progress-log-r298.md) · [`r299`](archive/progress-log-r299.md) · [`r300`](archive/progress-log-r300.md) · [`r301`](archive/progress-log-r301.md) · [`r302`](archive/progress-log-r302.md) · [`r303`](archive/progress-log-r303.md) · [`r304`](archive/progress-log-r304.md) · [`r305`](archive/progress-log-r305.md) · [`r306`](archive/progress-log-r306.md) · [`r307`](archive/progress-log-r307.md) · [`r308`](archive/progress-log-r308.md) · [`r309`](archive/progress-log-r309.md) · [`r310`](archive/progress-log-r310.md) · [`r311`](archive/progress-log-r311.md) · [`r312`](archive/progress-log-r312.md) · [`r313`](archive/progress-log-r313.md) · [`r314`](archive/progress-log-r314.md) · [`r315`](archive/progress-log-r315.md) · [`r316`](archive/progress-log-r316.md) · [`r317`](archive/progress-log-r317.md)


## 相关入口

- 工程专题（显示控制器、EXPEED 链路、指令覆盖、设备验收、逐轮交接）：[`../qemu-fr/docs/`](../qemu-fr/docs/README.md)
- 专题报告 / 实测数据 / 屏幕画廊：[`../results/analysis/README.md`](../results/analysis/README.md)（完整逐轮报告索引与 `round-index-*.md` 指针见该主索引）
- 仓库总览与当前状态：[`../README.md`](../README.md)
