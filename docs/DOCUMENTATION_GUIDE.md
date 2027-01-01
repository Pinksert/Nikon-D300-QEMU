# 文档整理与精简规范

> 适用范围：本仓库全部 Markdown 文档（`README.md`、`README.en.md`、`KNOWN_ISSUES.md`、`docs/`、`qemu-fr/docs/`、`results/analysis/`）。定时任务**每一轮**均须按本规范整理，详见 [`KNOWN_ISSUES.md`](../KNOWN_ISSUES.md) §六。

## 1. 分层原则

| 层级 | 路径 | 维护方式与约束 |
| --- | --- | --- |
| 当前入口 | `README.md`、`README.en.md`、`KNOWN_ISSUES.md` | 只写当前状态、开放问题与入口；**禁止逐轮追加长段落**，历史以链接指向专题报告与日志 |
| 活跃日志与索引 | `docs/progress-log.md`、`results/analysis/README.md` | 只保留**最近轮次**（约 10–11 条）；超出即把旧段**逐字迁出**并留指针 |
| 工程与规范 | `docs/*.md`、`qemu-fr/docs/*.md` | 按主题维护；专题正文只写结论与一手依据，原始大段日志/转储放 `results/analysis/artifacts/` |
| 历史归档 | `docs/archive/`、`results/analysis/round-index-*.md` | **原文逐字保留**，仅调整相对链接前缀并加归档头，不删改历史结论；引用旧编号时指向归档 |
| 原始证据 | `results/ser/*.txt`、`results/frbox/*.txt`、`results/analysis/artifacts/`、`data/*.bin` | 探针原始输出与固件镜像，**不因体积大而删除**；精简只针对重复叙述与索引冗余 |

**禁止事项**：不删除 `docs/archive/` 历史快照与原始证据；不把已勘误的旧口径重新引入活跃文档；不修改 `docs/03-frbox.md` 等明确标注为历史参考的手册；不引入本地主机绝对路径（见 [`UPLOAD_RULES.md`](UPLOAD_RULES.md)）。

## 2. 体积上限与迁移手法

活跃入口与活跃索引的软上限为 **100 KB**（`audit_docs.py --max-active-kb 100`）。超限按以下方式处理：

1. `docs/progress-log.md`：把较早的 `## Round N` 连续段逐字迁往 `docs/archive/progress-log-r<from>-r<to>.md`；主文件头部留一行归档链接 + 维护约定，正文只保留最近轮次。迁出段中相对链接需从 `../` 调整为 `../../`，并补正同目录文档链接为 `../`。
2. `results/analysis/README.md`：把「每轮新增」表迁往同目录 `results/analysis/round-index-r<from>-r<to>.md`（同目录链接无需改写）；**文件名区间须与实际收录轮次一致**，迁移时按报告去重、统一升/降序并同步改写主索引指针，不保留跨文件重复行；主索引保留独立小节的最近 11 轮速查与完整逐轮索引指针，不叠加多个仅改名未对齐的碎片索引。
3. 新专题报告：在主索引只追加**一行**（报告、PASS 数、一句结论、链接），不复制正文。


2027-01-01 全项目文档整理（Round 302 后专项）：统一去重精简全部活跃文档并同步 Round 302 口径——`KNOWN_ISSUES.md` 90→82 KB（压缩重复的 P1 选点长段、R266–R290 归档串与基线摘要，保留 R291–R302 全部活跃实证与报告链接）；`README.md` 31→24 KB、`README.en.md` 33→26 KB（R301/R299/R298/R296 压缩为带链接摘要，更早轮次归并为索引指针，新增本轮文档整理状态）；`docs/README.md` 18→7 KB（60+ 重复归档行按类别归并，全部归档链接逐项核对保留）；`docs/progress-log.md` 头部归档串压缩为区间/单轮两行链接且全部保留，标题改为 12 轮滑窗；`docs/DOCUMENTATION_GUIDE.md` 19→11 KB（R290–R299 逐轮整理记录合并汇总）；`qemu-fr/README.md` 与 `qemu-fr/docs/README.md` 过期基线更新至 Round 302；`results/README.md` 报告数 428→455、artifact 354；全仓 `audit_docs.py --max-active-kb 100`：569 文件 / 2219 相对链接 / 0 断链 / 0 oversized / 0 重复标题；无代码、探针或环境变量改动。
2027-01-01 Round 302 单轮整理：`docs/progress-log.md` 新增 R302 段并把 R290 逐字迁至 [`archive/progress-log-r290.md`](archive/progress-log-r290.md)（活跃日志收敛为 R291–R302 共 12 轮）；`KNOWN_ISSUES.md` 在 §一.1 新增 R302 实证段并把 R290 逐字迁至 [`archive/known-issues-p1-chain-detail-r290.md`](archive/known-issues-p1-chain-detail-r290.md)（§一.1 活跃段收敛为 R291–R302，同步最近提交/469 探针/455 报告/354 artifact 计数）；`results/analysis/README.md` 新增 R302 速查行并把 R290 行逐字迁至 [`../results/analysis/round-index-r290.md`](../results/analysis/round-index-r290.md)（主索引速查收敛为 R291–R302 共 12 行）及同步 455 篇报告/354 个 artifact 子目录；`README.md`/`README.en.md` 同步 R302 状态与 455 篇报告/469 个探针计数；`docs/README.md` 同步活跃日志至 R291–R302 共 12 轮并登记 R290 归档与 `round-index-r290` 指针；`audit_docs.py` 0 断链。
- 2027-01-01 Round 303 单轮整理：`docs/progress-log.md` 新增 R303 段并把 R291 逐字迁至 [`archive/progress-log-r291.md`](archive/progress-log-r291.md)（活跃日志保持 R292–R303 共 12 轮）；`results/analysis/README.md` 把 R291 行迁入 [`round-index-r291.md`](../results/analysis/round-index-r291.md) 并同步报告 456 篇/artifact 355 个/探针 470 个计数。
- 2027-01-01 Round 308 单轮整理：`docs/progress-log.md` 新增 R308 段并把 R296 逐字迁至 [`archive/progress-log-r296.md`](archive/progress-log-r296.md)（活跃日志收敛为 R297–R308 共 12 轮）；`KNOWN_ISSUES.md` 在 §一.1 新增 R308 实证段并把 §一.3 R296 原文迁至 [`archive/known-issues-p1-chain-detail-r296.md`](archive/known-issues-p1-chain-detail-r296.md)（§一.1 活跃段 R297–R308，同步 475 探针/461 报告/360 artifact/`source_sites=2679` 计数）；`results/analysis/README.md` 新增 R308 速查行并把 R296 行迁入 [`round-index-r296.md`](../results/analysis/round-index-r296.md)；`README.md`/`README.en.md`、`docs/README.md`、`qemu-fr/README.md`、`qemu-fr/docs/README.md`、`results/README.md` 同步 Round 308 状态与计数。
- 2027-01-01 Round 307 单轮整理：`docs/progress-log.md` 新增 R307 段并把 R295 逐字迁至 [`archive/progress-log-r295.md`](archive/progress-log-r295.md)（活跃日志收敛为 R296–R307 共 12 轮）；`KNOWN_ISSUES.md` 在 §一.1 新增 R307 实证段并把 R291–R295 逐字迁至 [`archive/known-issues-p1-chain-detail-r291.md`](archive/known-issues-p1-chain-detail-r291.md)–`r295`（补齐此前缺失归档，§一.1 活跃段收敛为 R296–R307，同步 474 探针/460 报告/359 artifact 计数）；`results/analysis/README.md` 新增 R307 速查行并把 R295 行逐字迁至 [`round-index-r295.md`](../results/analysis/round-index-r295.md)（主索引速查收敛为 R296–R307 共 12 行）；`README.md`/`README.en.md`、`docs/README.md`、`qemu-fr/README.md`、`qemu-fr/docs/README.md`、`results/README.md` 全部同步 R307 基线与计数；`audit_docs.py` 0 断链。
- 2027-01-01 Round 306 单轮整理：`docs/progress-log.md` 新增 R306 段并把 R294 逐字迁至 [`archive/progress-log-r294.md`](archive/progress-log-r294.md)（活跃日志收敛为 R295–R306 共 12 轮）；`results/analysis/README.md` 把 R294 行迁入 [`round-index-r294.md`](../results/analysis/round-index-r294.md) 并同步报告 459 篇/artifact 358 个/探针 473 个计数；`README.md`/`README.en.md`、`KNOWN_ISSUES.md`、`docs/README.md`、`qemu-fr/README.md`、`qemu-fr/docs/README.md`、`results/README.md` 全部同步 R306 基线与计数；`audit_docs.py` 0 断链。
- 2027-01-01 Round 305 单轮整理：`docs/progress-log.md` 新增 R305 段并把 R293 逐字迁至 [`archive/progress-log-r293.md`](archive/progress-log-r293.md)（活跃日志收敛为 R294–R305 共 12 轮）；`results/analysis/README.md` 把 R293 行迁入 [`round-index-r293.md`](../results/analysis/round-index-r293.md) 并同步报告 458 篇/artifact 357 个/探针 472 个计数；`README.md`/`README.en.md`、`KNOWN_ISSUES.md`、`docs/README.md`、`qemu-fr/README.md`、`qemu-fr/docs/README.md`、`results/README.md` 全部同步 R305 基线与计数；`audit_docs.py` 0 断链。
- 2027-01-01 Round 304 单轮整理：`docs/progress-log.md` 新增 R304 段并把 R292 逐字迁至 [`archive/progress-log-r292.md`](archive/progress-log-r292.md)（活跃日志保持 R293–R304 共 12 轮）；`results/analysis/README.md` 把 R292 行迁入 [`round-index-r292.md`](../results/analysis/round-index-r292.md) 并同步报告 457 篇/artifact 356 个/探针 471 个计数。
2027-01-01 Round 301 单轮整理：`docs/progress-log.md` 新增 R301 段并把 R289 逐字迁至 [`archive/progress-log-r289.md`](archive/progress-log-r289.md)（活跃日志收敛为 R290–R301 共 12 轮）；`KNOWN_ISSUES.md` 在 §一.1 新增 R301 实证段并把 R289 逐字迁至 [`archive/known-issues-p1-chain-detail-r289.md`](archive/known-issues-p1-chain-detail-r289.md)（§一.1 活跃段收敛为 R290–R301，同步最近提交/468 探针/454 报告/353 artifact 计数）；`results/analysis/README.md` 新增 R301 速查行并把 R289 行逐字迁至 [`../results/analysis/round-index-r289.md`](../results/analysis/round-index-r289.md)（主索引速查收敛为 R290–R301 共 12 行）及同步 454 篇报告/353 个 artifact 子目录；`README.md`/`README.en.md` 同步 R301 状态与 454 篇报告/468 个探针计数；`docs/README.md` 同步活跃日志至 R290–R301 共 12 轮并登记 R289 归档与 `round-index-r289` 指针；全仓文档去重精简并复核上传红线，`audit_docs.py` 0 断链。
2027-01-01 Round 300 十轮全项目文档大整理：`docs/progress-log.md` 新增 R300 段并把 R288 逐字迁至 [`archive/progress-log-r288.md`](archive/progress-log-r288.md)（活跃日志收敛为 R289–R300 共 12 轮，标题同步 Round 289 起）；`KNOWN_ISSUES.md` 在 §一.1 新增 R300 实证段并把 R288 逐字迁至 [`archive/known-issues-p1-chain-detail-r288.md`](archive/known-issues-p1-chain-detail-r288.md)（§一.1 活跃段收敛为 R289–R300，同步最近提交/467 探针/453 报告/352 artifact/`source_sites=2675` 计数）；`results/analysis/README.md` 新增 R300 速查行并把 R288 行逐字迁至 [`../results/analysis/round-index-r288.md`](../results/analysis/round-index-r288.md)（主索引速查收敛为 R289–R300 共 12 行）及同步 453 篇报告/352 个 artifact 子目录；`README.md`/`README.en.md` 同步 R300 状态与 453 篇报告/467 个探针计数；`docs/README.md` 同步活跃日志至 R289–R300 共 12 轮并登记两个 R288 归档与 `round-index-r287/r288` 指针；全仓 Markdown/索引统一去重、清理过时轮次/计数表述并复核上传红线，`audit_docs.py` 0 断链/0 oversized/0 重复标题。
2027-01-01 Round 290–R299 单轮整理汇总：各轮均按本规范同步 `docs/progress-log.md`/`KNOWN_ISSUES.md` 活跃段与旧段逐字归档、`results/analysis/README.md` 速查行及报告/探针/artifact 计数、中英文 README 状态与 `docs/README.md` 归档指针；逐轮明细见 [`docs/progress-log.md`](progress-log.md)、[`docs/README.md`](README.md) 历史归档表与各轮报告。

2027-01-01 Round 281–R289 单轮整理汇总：各轮均同步 `docs/progress-log.md`/`KNOWN_ISSUES.md` 活跃段与旧段逐字归档、`results/analysis/README.md` 速查行及计数、中英文 README 状态与 448–456 探针/434–442 报告/333–341 artifact 计数；逐轮明细与归档指针见 [`docs/progress-log.md`](progress-log.md) 及各轮报告。

2026-12-31 Round 280 全项目文档大整理：`KNOWN_ISSUES.md` 把 §一.1 R266–R273 逐轮段落逐字迁至 [`archive/known-issues-p1-chain-detail-r266-r273.md`](archive/known-issues-p1-chain-detail-r266-r273.md)（活跃入口保留 R274–R280）；`docs/progress-log.md` 把 R268–R269 逐字迁至 [`archive/progress-log-r268-r269.md`](archive/progress-log-r268-r269.md)（活跃日志收敛为 R270–R280 共 11 轮）；`results/analysis/README.md` 把 R254–R269 速查行逐字迁至 [`../results/analysis/round-index-r254-r269.md`](../results/analysis/round-index-r254-r269.md)（主索引速查收敛为 R270–R280 共 11 行）；`docs/README.md` 补齐 `progress-log-r267.md` 指针并登记新归档，`README.md`/`README.en.md` 同步 R280 状态与 433 篇报告/447 个探针计数；`audit_docs.py` 全仓 0 断链。

2026-12-31 精简结果：`README.md` 78 KB→21 KB、`README.en.md` 83 KB→22 KB（逐轮长条目与近期轮次速查表逐字迁至 [`archive/readme-milestones-2026-12-31.md`](archive/readme-milestones-2026-12-31.md) 与 [English](archive/readme-milestones-2026-12-31.en.md)）；`KNOWN_ISSUES.md` 101 KB→41 KB（§一.1 逐轮断点链表与关键取证摘要迁至 [`archive/known-issues-p1-chain-detail-r157-r264.md`](archive/known-issues-p1-chain-detail-r157-r264.md)）；`docs/progress-log.md` 64 KB→44 KB（R250–254 迁至 [`archive/progress-log-r250-r254.md`](archive/progress-log-r250-r254.md)）；`results/analysis/README.md` 86 KB→61 KB（速查表收敛至最近 11 轮，R223–R253 迁至 [`../results/analysis/round-index-r223-r253.md`](../results/analysis/round-index-r223-r253.md) 并合并原 R249–250 碎片索引）；`qemu-fr/docs/` 的 `code-review-handover.md`（161 KB）与 `realos-dispatch.md`（462 KB）移入 [`../../qemu-fr/docs/archive/`](../qemu-fr/docs/archive/)，全仓相对链接已重写、`audit_docs.py` 0 断链。

2026-12-30 首次整理结果：`docs/progress-log.md` 403 KB → 40 KB（R27–170 迁至 [`archive/progress-log-r27-r170.md`](archive/progress-log-r27-r170.md)）；`results/analysis/README.md` 130 KB → 38 KB（逐轮表迁至 [`../results/analysis/round-index-r28-r198.md`](../results/analysis/round-index-r28-r198.md)）；原文零丢失、全仓相对链接 0 断链。

## 3. 每一轮定时任务的文档整理清单

每轮（无论是否取得新 P1 证据）均须执行并汇报：

1. 运行 `python3 qemu-fr/tools/audit_docs.py`，确认 `0 broken links`、`0 oversized active docs`、`0 duplicate headings`。
2. 检查本轮新增的探针/报告是否只在索引追加一行、是否在 `docs/progress-log.md` 与 `results/analysis/README.md` 最近速查中登记，是否导致活跃文件越过 100 KB；若越过，立即按 §2 逐字迁出旧段。
3. 刷新过期计数与轮次上限（探针数、专题报告数、`env_total`/`undocumented_device`、`Round 2–N` 表述），以当次 `audit_assertions.py` / `audit_boundaries.py` 实测为准；已勘误口径（R180/R189/R192/R153 等）不得回潮。
4. 检查中英 README 与 `KNOWN_ISSUES.md` 口径一致；发现断链、重复标题或自相矛盾的旧数字即修。
5. 提交前执行 `python3 qemu-fr/tools/check_upload_rules.py`（默认 `pending` 模式）、提交后执行 `python3 qemu-fr/tools/check_upload_rules.py --mode head`，确认 0 处本地主机绝对路径且包含 `README.md`（`--mode` 仅接受 `pending`/`head`，缺参或非法值退出码为 2）。
