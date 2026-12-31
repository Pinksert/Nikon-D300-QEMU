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


2027-01-01 Round 289 单轮整理：`docs/progress-log.md` 新增 R289 段并把 R277 逐字迁至 [`archive/progress-log-r277.md`](archive/progress-log-r277.md)（活跃日志收敛为 R278–R289 共 12 轮）；`KNOWN_ISSUES.md` 新增 R289 实证段并把 R277 逐字迁至 [`archive/known-issues-p1-chain-detail-r277.md`](archive/known-issues-p1-chain-detail-r277.md)（活跃 §一.1 收敛为 R278–R289 共 12 段），同步最近提交/456 探针/442 报告/341 artifact 计数；`results/analysis/README.md` 新增 R289 速查行（R270–R289 共 20 行）并同步 442 篇报告/341 个 artifact 子目录；`README.md`/`README.en.md` 同步 R289 状态与 442 篇报告/456 个探针计数；`docs/README.md` 同步活跃日志至 R278–R289 共 12 轮并登记两个归档。

2027-01-01 Round 288 单轮整理：`docs/progress-log.md` 新增 R288 段并把 R276 逐字迁至 [`archive/progress-log-r276.md`](archive/progress-log-r276.md)（活跃日志收敛为 R277–R288 共 12 轮）；`KNOWN_ISSUES.md` 新增 R288 实证段并把 R276 逐字迁至 [`archive/known-issues-p1-chain-detail-r276.md`](archive/known-issues-p1-chain-detail-r276.md)（活跃 §一.1 收敛为 R277–R288 共 12 段），同步最近提交/455 探针/441 报告/340 artifact 计数；`results/analysis/README.md` 新增 R288 速查行（R270–R288 共 19 行）并同步 441 篇报告/340 个 artifact 子目录；`README.md`/`README.en.md` 同步 R288 状态与 441 篇报告/455 个探针计数；`docs/README.md` 同步活跃日志至 R277–R288 共 12 轮并登记两个归档。

2027-01-01 Round 287 单轮整理：`docs/progress-log.md` 新增 R287 段并把 R275 逐字迁至 [`archive/progress-log-r275.md`](archive/progress-log-r275.md)（活跃日志收敛为 R276–R287 共 12 轮）；`KNOWN_ISSUES.md` 新增 R287 实证段并把 R275 逐字迁至 [`archive/known-issues-p1-chain-detail-r275.md`](archive/known-issues-p1-chain-detail-r275.md)（活跃 §一.1 收敛为 R276–R287 共 12 段），同步最近提交/454 探针/440 报告/339 artifact 计数；`results/analysis/README.md` 新增 R287 速查行（R270–R287 共 18 行）并同步 440 篇报告/339 个 artifact 子目录；`README.md`/`README.en.md` 同步 R287 状态与 440 篇报告/454 个探针计数；`docs/README.md` 同步活跃日志至 R276–R287 共 12 轮并登记两个归档。

2027-01-01 Round 286 单轮整理：`docs/progress-log.md` 新增 R286 段并把 R274 逐字迁至 [`archive/progress-log-r274.md`](archive/progress-log-r274.md)（活跃日志收敛为 R275–R286 共 12 轮）；`KNOWN_ISSUES.md` 新增 R286 实证段并把 R274 逐字迁至 [`archive/known-issues-p1-chain-detail-r274.md`](archive/known-issues-p1-chain-detail-r274.md)（活跃 §一.1 收敛为 R275–R286 共 12 段），同步最近提交/453 探针/439 报告/338 artifact 计数；`results/analysis/README.md` 新增 R286 速查行（R270–R286 共 17 行）并同步 439 篇报告/338 个 artifact 子目录；`README.md`/`README.en.md` 同步 R286 状态与 439 篇报告/453 个探针计数；`docs/README.md` 同步活跃日志至 R275–R286 共 12 轮并登记两个归档。

2027-01-01 Round 285 单轮整理：`docs/progress-log.md` 新增 R285 段并把 R273 逐字迁至 [`archive/progress-log-r273.md`](archive/progress-log-r273.md)（活跃日志收敛为 R274–R285 共 12 轮）；`results/analysis/README.md` 新增 R285 速查行（R270–R285 共 16 行）并同步 438 篇报告/337 个 artifact 子目录；`KNOWN_ISSUES.md` 增加 R285 实证段并同步最近提交/计数；`README.md`/`README.en.md` 同步 R285 状态与 438 篇报告/452 个探针计数；`docs/README.md` 同步活跃日志至 R274–R285 共 12 轮并登记归档。

2027-01-01 Round 284 单轮整理：`docs/progress-log.md` 新增 R284 段并把 R272 逐字迁至 [`archive/progress-log-r272.md`](archive/progress-log-r272.md)（活跃日志收敛为 R273–R284 共 12 轮）；`results/analysis/README.md` 新增 R284 速查行（R270–R284 共 15 行）并同步 437 篇报告/336 个 artifact 子目录；`KNOWN_ISSUES.md` 增加 R284 实证段并同步最近提交/计数；`README.md`/`README.en.md` 同步 R284 状态与 437 篇报告/451 个探针计数；`docs/README.md` 同步活跃日志至 R273–R284 共 12 轮并登记归档。

2026-12-31 Round 283 单轮整理：`docs/progress-log.md` 新增 R283 段并把 R271 逐字迁至 [`archive/progress-log-r271.md`](archive/progress-log-r271.md)（活跃日志收敛为 R272–R283 共 12 轮）；`results/analysis/README.md` 新增 R283 速查行（R270–R283 共 14 行）并同步 436 篇报告/335 个 artifact 子目录；`KNOWN_ISSUES.md` 增加 R283 实证段并同步最近提交/计数；`README.md`/`README.en.md` 同步 R283 状态与 436 篇报告/450 个探针计数；`docs/README.md` 同步活跃日志至 R272–R283 共 12 轮并登记归档。

2026-12-31 Round 282 单轮整理：`docs/progress-log.md` 新增 R282 段并把 R270 逐字迁至 [`archive/progress-log-r270.md`](archive/progress-log-r270.md)（活跃日志收敛为 R271–R282 共 12 轮）；`results/analysis/README.md` 新增 R282 速查行（R270–R282 共 13 行，R254–R269 已在逐轮索引）并同步 435 篇报告/334 个 artifact 子目录；`KNOWN_ISSUES.md` 增加 R282 实证段并同步最近提交/计数；`README.md`/`README.en.md` 同步 R282 状态与 435 篇报告/449 个探针计数；`docs/README.md` 同步活跃日志至 R271–R282 共 12 轮并登记归档。

2026-12-31 Round 281 单轮整理：`results/analysis/README.md` 目录表移除误置的 R280 整行并移回「最近速查」表，新增 R281 行（R270–R281 共 12 行）；`KNOWN_ISSUES.md` 增加 R281 实证段并同步最近提交/计数；`README.md`/`README.en.md` 同步 R281 状态与 434 篇报告/448 个探针计数；`docs/README.md` 同步活跃日志至 R270–R281 共 12 轮。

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
