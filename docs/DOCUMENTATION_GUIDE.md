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


2027-01-01 Round 298 单轮整理：`docs/progress-log.md` 新增 R298 段并把 R286 逐字迁至 [`archive/progress-log-r286.md`](archive/progress-log-r286.md)（活跃日志收敛为 R287–R298 共 12 轮）；`KNOWN_ISSUES.md` 在 §一.1 新增 R298 实证段并把 R286 逐字迁至 [`archive/known-issues-p1-chain-detail-r286.md`](archive/known-issues-p1-chain-detail-r286.md)（§一.1 活跃段收敛为 R287–R298 共 11 段），同步最近提交/465 探针/451 报告/350 artifact 计数并订正 R223 `fw_initial_idx=0xA6` 负下标口径；`results/analysis/README.md` 新增 R298 速查行并把 R286 行逐字迁至 [`../results/analysis/round-index-r286.md`](../results/analysis/round-index-r286.md)（主索引速查收敛为 R287–R298 共 12 行）及同步 451 篇报告/350 个 artifact 子目录；`README.md`/`README.en.md` 同步 R298 状态与 451 篇报告/465 个探针计数；`docs/README.md` 同步活跃日志至 R287–R298 共 12 轮并登记 R286 归档；`audit_docs.py` 全仓 0 断链。
2027-01-01 Round 297 单轮整理：`docs/progress-log.md` 新增 R297 段并把 R285 逐字迁至 [`archive/progress-log-r285.md`](archive/progress-log-r285.md)（活跃日志收敛为 R286–R297 共 12 轮）；`KNOWN_ISSUES.md` 在 §一.1 新增 R297 实证段并把 R285 逐字迁至 [`archive/known-issues-p1-chain-detail-r285.md`](archive/known-issues-p1-chain-detail-r285.md)（§一.1 活跃段收敛为 R286–R297 共 12 段），同步最近提交/464 探针/450 报告/349 artifact 计数；`results/analysis/README.md` 新增 R297 速查行并把 R285 行逐字迁至 [`../results/analysis/round-index-r285.md`](../results/analysis/round-index-r285.md)（主索引速查收敛为 R286–R297 共 12 行）及同步 450 篇报告/349 个 artifact 子目录；`README.md`/`README.en.md` 同步 R297 状态与 450 篇报告/464 个探针计数；`docs/README.md` 同步活跃日志至 R286–R297 共 12 轮并登记两个 R285 归档；`audit_docs.py` 全仓 0 断链。
2027-01-01 Round 296 单轮整理：`docs/progress-log.md` 新增 R296 段并把 R284 逐字迁至 [`archive/progress-log-r284.md`](archive/progress-log-r284.md)（活跃日志收敛为 R285–R296 共 12 轮）；`KNOWN_ISSUES.md` 在 §一.3 新增 R296 实证段并把 §一.1 R284 逐字迁至 [`archive/known-issues-p1-chain-detail-r284.md`](archive/known-issues-p1-chain-detail-r284.md)（§一.1 活跃段收敛为 R285–R295 共 11 段，§一.3 保留 OPEN），同步最近提交/463 探针/449 报告/348 artifact 计数；`results/analysis/README.md` 新增 R296 速查行并把 R284 行逐字迁至 [`../results/analysis/round-index-r284.md`](../results/analysis/round-index-r284.md)（主索引速查收敛为 R285–R296 共 12 行）及同步 449 篇报告/348 个 artifact 子目录；`README.md`/`README.en.md` 同步 R296 状态与 449 篇报告/463 个探针计数；`docs/README.md` 同步活跃日志至 R285–R296 共 12 轮并登记两个 R284 归档；`audit_docs.py` 全仓 0 断链。
2027-01-01 Round 295 单轮整理：`docs/progress-log.md` 新增 R295 段并把 R283 逐字迁至 [`archive/progress-log-r283.md`](archive/progress-log-r283.md)（活跃日志收敛为 R284–R295 共 12 轮）；`KNOWN_ISSUES.md` 新增 R295 实证段并把 R283 逐字迁至 [`archive/known-issues-p1-chain-detail-r283.md`](archive/known-issues-p1-chain-detail-r283.md)（活跃 §一.1 收敛为 R284–R295 共 12 段），同步最近提交/462 探针/448 报告/347 artifact 计数；`results/analysis/README.md` 新增 R295 速查行并把 R283 行逐字迁至 [`../results/analysis/round-index-r283.md`](../results/analysis/round-index-r283.md)（主索引速查收敛为 R284–R295 共 12 行）及同步 448 篇报告/347 个 artifact 子目录；`README.md`/`README.en.md` 同步 R295 状态与 448 篇报告/462 个探针计数；`docs/README.md` 同步活跃日志至 R284–R295 共 12 轮并登记三个 R283 归档；`audit_docs.py` 全仓 0 断链。
2027-01-01 Round 294 单轮整理：`docs/progress-log.md` 新增 R294 段并把 R282 逐字迁至 [`archive/progress-log-r282.md`](archive/progress-log-r282.md)（活跃日志收敛为 R283–R294 共 12 轮）；`KNOWN_ISSUES.md` 新增 R294 实证段并把 R282 逐字迁至 [`archive/known-issues-p1-chain-detail-r282.md`](archive/known-issues-p1-chain-detail-r282.md)（活跃 §一.1 收敛为 R283–R294 共 12 段），同步最近提交/461 探针/447 报告/346 artifact 计数；`results/analysis/README.md` 新增 R294 速查行并把 R282 行逐字迁至 [`../results/analysis/round-index-r282.md`](../results/analysis/round-index-r282.md)（主索引速查收敛为 R283–R294 共 12 行）及同步 447 篇报告/346 个 artifact 子目录；`README.md`/`README.en.md` 同步 R294 状态与 447 篇报告/461 个探针计数；`docs/README.md` 同步活跃日志至 R283–R294 共 12 轮并登记两个 R282 归档；`audit_docs.py` 全仓 0 断链。
2027-01-01 Round 293 单轮整理：`docs/progress-log.md` 新增 R293 段并把 R281 逐字迁至 [`archive/progress-log-r281.md`](archive/progress-log-r281.md)（活跃日志收敛为 R282–R293 共 12 轮）；`KNOWN_ISSUES.md` 新增 R293 实证段并把 R281 逐字迁至 [`archive/known-issues-p1-chain-detail-r281.md`](archive/known-issues-p1-chain-detail-r281.md)（活跃 §一.1 收敛为 R282–R293 共 12 段），同步最近提交/460 探针/446 报告/345 artifact 计数；`results/analysis/README.md` 新增 R293 速查行并把 R281 行逐字迁至 [`../results/analysis/round-index-r281.md`](../results/analysis/round-index-r281.md)（主索引速查收敛为 R282–R293 共 12 行）及同步 446 篇报告/345 个 artifact 子目录；`README.md`/`README.en.md` 同步 R293 状态与 446 篇报告/460 个探针计数；`docs/README.md` 同步活跃日志至 R282–R293 共 12 轮并登记两个 R281 归档；`audit_docs.py` 全仓 0 断链。
2027-01-01 Round 292 单轮整理：`docs/progress-log.md` 新增 R292 段并把 R280 逐字迁至 [`archive/progress-log-r280.md`](archive/progress-log-r280.md)（活跃日志收敛为 R281–R292 共 12 轮）；`KNOWN_ISSUES.md` 新增 R292 实证段并把 R280 逐字迁至 [`archive/known-issues-p1-chain-detail-r280.md`](archive/known-issues-p1-chain-detail-r280.md)（活跃 §一.1 收敛为 R281–R292 共 12 段），同步最近提交/459 探针/445 报告/344 artifact 计数；`results/analysis/README.md` 新增 R292 速查行并把 R280 行逐字迁至 [`../results/analysis/round-index-r280.md`](../results/analysis/round-index-r280.md)（主索引速查收敛为 R281–R292 共 12 行）及同步 445 篇报告/344 个 artifact 子目录；`README.md`/`README.en.md` 同步 R292 状态与 445 篇报告/459 个探针计数；`docs/README.md` 同步活跃日志至 R281–R292 共 12 轮并登记两个 R280 归档；`audit_docs.py` 全仓 0 断链。

2027-01-01 Round 291 单轮整理：`docs/progress-log.md` 新增 R291 段并把 R279 逐字迁至 [`archive/progress-log-r279.md`](archive/progress-log-r279.md)（活跃日志收敛为 R280–R291 共 12 轮）；`KNOWN_ISSUES.md` 新增 R291 实证段并把 R279 逐字迁至 [`archive/known-issues-p1-chain-detail-r279.md`](archive/known-issues-p1-chain-detail-r279.md)（活跃 §一.1 收敛为 R280–R291 共 12 段），同步最近提交/458 探针/444 报告/343 artifact 计数；`results/analysis/README.md` 新增 R291 速查行并同步 444 篇报告/343 个 artifact 子目录；`README.md`/`README.en.md` 同步 R291 状态与 444 篇报告/458 个探针计数；`docs/README.md` 同步活跃日志至 R280–R291 共 12 轮并登记两个 R279 归档；`audit_docs.py` 全仓 0 断链。

2027-01-01 Round 290 十轮全项目文档大整理：`docs/progress-log.md` 新增 R290 段并把 R278 逐字迁至 [`archive/progress-log-r278.md`](archive/progress-log-r278.md)（活跃日志收敛为 R279–R290 共 12 轮）；`KNOWN_ISSUES.md` 新增 R290 实证段并把 R278 逐字迁至 [`archive/known-issues-p1-chain-detail-r278.md`](archive/known-issues-p1-chain-detail-r278.md)（活跃 §一.1 收敛为 R279–R290 共 12 段），同步最近提交/457 探针/443 报告/342 artifact 计数；`results/analysis/README.md` 新增 R290 速查行并把 R270–R279 逐字迁至 [`../results/analysis/round-index-r270-r279.md`](../results/analysis/round-index-r270-r279.md)（主索引速查收敛为 R280–R290 共 11 行）及同步 443 篇报告/342 个 artifact 子目录；`README.md`/`README.en.md` 同步 R290 状态与 443 篇报告/457 个探针计数；`docs/README.md` 同步活跃日志至 R279–R290 共 12 轮并登记两个 R278 归档；`audit_docs.py` 全仓 0 断链。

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
