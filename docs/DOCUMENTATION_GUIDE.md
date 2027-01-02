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
2. `results/analysis/README.md`：把「每轮新增」表迁往同目录 `results/analysis/round-index-r<from>-r<to>.md`（同目录链接无需改写）；**文件名区间须与实际收录轮次一致**，迁移时按报告去重、统一升/降序并同步改写主索引指针，不保留跨文件重复行；主索引保留独立小节的最近轮次速查（默认约 10–11 轮，全项目整理时可进一步迁出收敛）与完整逐轮索引指针，不叠加多个仅改名未对齐的碎片索引。
3. 新专题报告：在主索引只追加**一行**（报告、PASS 数、一句结论、链接），不复制正文。


### 整理记录

- 2026-12-30 首次整理、2026-12-31 精简、2027-01-01 Round 302 后全项目专项及 Round 280–R309 逐轮/十轮整理记录，原文归档至 [`archive/documentation-cleanup-log-2026-2027.md`](archive/documentation-cleanup-log-2026-2027.md)。
- 2027-01-02 Round 310 十轮全项目文档大整理：全仓 Markdown/索引统一去重、更新轮次与计数并核对相对链接——`docs/progress-log.md` 活跃日志收敛为 R299–R310 共 12 轮（R298 原文迁 `archive/progress-log-r298.md`）；`KNOWN_ISSUES.md` §一.1 活跃段收敛为 R307–R310（R306 段迁 `archive/known-issues-p1-chain-detail-r306.md`），同步 Round 310、477 探针/463 报告/362 artifact/`source_sites=2682`；`results/analysis/README.md` 速查表收敛为 R307–R310 共 4 行（R306 行迁 `round-index-r306.md`）；`README.md`/`README.en.md`、`docs/README.md`、`qemu-fr/README.md`、`qemu-fr/docs/README.md`、`results/README.md` 同步 Round 310 基线与计数；`docs/archive/documentation-cleanup-log-2026-2027.md` 追加本轮大整理记录；`audit_docs.py` `files=604`/`relative_links=2300`/`broken=0`/`active=8`/`oversized=0`/`dup_headings=0`；无代码、探针或环境变量改动。
- 2027-01-02 Round 311 文档整理：`docs/progress-log.md` 活跃日志收敛为 R300–R311 共 12 轮（R299 原文迁 `archive/progress-log-r299.md`）；`KNOWN_ISSUES.md` §一.1 活跃段收敛为 R308–R311（R307 段迁 `archive/known-issues-p1-chain-detail-r307.md`）；`results/analysis/README.md` 速查表收敛为 R308–R311 共 4 行（R307 行迁 `round-index-r307.md`）；同步 Round 311、478 探针/464 报告/363 artifact 与 `source_sites=2682`；`README.md`/`README.en.md` 与各索引计数同步。
- 2027-01-02 Round 312 整理：progress-log 滑窗 R301–R312（R300 迁 `docs/archive/progress-log-r300.md`）；KNOWN §一 活跃段 R309–R312（R308 迁 `docs/archive/known-issues-p1-chain-detail-r308.md`）；最近速查 R309–R312（R308 迁 `results/analysis/round-index-r308.md`）；探针 479 / 专题报告 465 / artifact 364 / `source_sites=2685`。
- 2027-01-02 Round 313 整理：progress-log 滑窗 R302–R313（R301 迁 `docs/archive/progress-log-r301.md`）；KNOWN §一 活跃段 R310–R313（R309 迁 `docs/archive/known-issues-p1-chain-detail-r309.md`）；最近速查 R310–R313（R309 迁 `results/analysis/round-index-r309.md`）；探针 480 / 专题报告 466 / artifact 365 / `source_sites=2686` / `env_total=695` / `device_vars=321`。
- 2027-01-02 Round 314 整理：progress-log 滑窗 R303–R314（R302 迁 `docs/archive/progress-log-r302.md`）；KNOWN §一 活跃段 R311–R314（R310 迁 `docs/archive/known-issues-p1-chain-detail-r310.md`）；最近速查 R311–R314（R310 迁 `results/analysis/round-index-r310.md`）；探针 481 / 专题报告 467 / artifact 366 / `source_sites=2687` / `env_total=696` / `device_vars=322`。
- 2027-01-02 Round 315 整理：progress-log 滑窗 R304–R315（R303 迁 `docs/archive/progress-log-r303.md`）；KNOWN §一 活跃段 R312–R315（R311 迁 `docs/archive/known-issues-p1-chain-detail-r311.md`）；最近速查 R312–R315（R311 迁 `results/analysis/round-index-r311.md`）；探针 482 / 专题报告 468 / artifact 367 / `source_sites=2687` / `env_total=696` / `device_vars=322`。
- 2027-01-02 Round 330 十轮全项目文档大整理：全仓 Markdown/索引去重精简并同步 Round 330 口径——`docs/progress-log.md` 新增 R330 段并把 R318 逐字迁至 [`archive/progress-log-r318.md`](archive/progress-log-r318.md)（活跃日志 R319–R330 共 12 轮）；`KNOWN_ISSUES.md` §一.1 新增 R330 实证段并把 R326 逐字迁至 [`archive/known-issues-p1-chain-detail-r326.md`](archive/known-issues-p1-chain-detail-r326.md)（活跃段 R327–R330），修正 §四旧计数 477/376→483/382，同步 497 探针/483 报告/382 artifact；`results/analysis/README.md` 新增 R330 速查行并把 R326 行逐字迁至 [`round-index-r326.md`](../results/analysis/round-index-r326.md)（速查表 R327–R330 共 4 行），压缩重复的逐轮索引列举并同步 483 篇/382 子目录；`README.md`/`README.en.md`、`docs/README.md`、`qemu-fr/README.md`、`qemu-fr/docs/README.md`、`results/README.md` 同步 Round 330 基线、归档指针与 497/483/382 计数；全仓 `audit_docs.py` `files=684`/`relative_links=2567`/`broken=0`/`active=8`/`oversized=0`/`dup_headings=0` 且 `check_upload_rules.py` PASS；无代码、探针或环境变量改动。
- 2027-01-02 Round 320 十轮全项目文档大整理：全仓 Markdown、`docs/`、`qemu-fr/docs/`、`results/analysis/` 索引统一去重并同步计数——`docs/progress-log.md` 新增 R320 段并把 R308 逐字迁至 [`archive/progress-log-r308.md`](archive/progress-log-r308.md)（活跃日志 R309–R320 共 12 轮）；`KNOWN_ISSUES.md` §一.1 新增 R320 实证段并把 R316 逐字迁至 [`archive/known-issues-p1-chain-detail-r316.md`](archive/known-issues-p1-chain-detail-r316.md)（活跃段 R317–R320），同步 487 探针/473 报告/372 artifact/`source_sites=2687`/`env_total=696`/`device_vars=322`；`results/analysis/README.md` 新增 R320 速查行并把 R316 行逐字迁至 [`round-index-r316.md`](../results/analysis/round-index-r316.md)（速查表 R317–R320 共 4 行）；`README.md`/`README.en.md`、`docs/README.md`、`qemu-fr/README.md`、`qemu-fr/docs/README.md`、`results/README.md` 同步 Round 320 基线与计数；详见 [`archive/documentation-cleanup-log-2026-2027.md`](archive/documentation-cleanup-log-2026-2027.md)；无代码、探针或环境变量改动。
- 2027-01-02 Round 319 整理：progress-log 滑窗 R308–R319（R307 迁 `docs/archive/progress-log-r307.md`）；KNOWN §一 活跃段 R316–R319（R315 迁 `docs/archive/known-issues-p1-chain-detail-r315.md`）；最近速查 R316–R319（R315 迁 `results/analysis/round-index-r315.md`）；探针 486 / 专题报告 472 / artifact 371 / `source_sites=2687` / `env_total=696` / `device_vars=322`。
- 2027-01-02 Round 318 整理：progress-log 滑窗 R307–R318（R306 迁 `docs/archive/progress-log-r306.md`）；KNOWN §一 活跃段 R315–R318（R314 迁 `docs/archive/known-issues-p1-chain-detail-r314.md`）；最近速查 R315–R318（R314 迁 `results/analysis/round-index-r314.md`）；探针 485 / 专题报告 471 / artifact 370 / `source_sites=2687` / `env_total=696` / `device_vars=322`。
- 2027-01-02 Round 317 整理：progress-log 滑窗 R306–R317（R305 迁 `docs/archive/progress-log-r305.md`）；KNOWN §一 活跃段 R314–R317（R313 迁 `docs/archive/known-issues-p1-chain-detail-r313.md`）；最近速查 R314–R317（R313 迁 `results/analysis/round-index-r313.md`）；探针 484 / 专题报告 470 / artifact 369 / `source_sites=2687` / `env_total=696` / `device_vars=322`。
- 2027-01-02 Round 316 整理：progress-log 滑窗 R305–R316（R304 迁 `docs/archive/progress-log-r304.md`）；KNOWN §一 活跃段 R313–R316（R312 迁 `docs/archive/known-issues-p1-chain-detail-r312.md`）；最近速查 R313–R316（R312 迁 `results/analysis/round-index-r312.md`）；探针 483 / 专题报告 469 / artifact 368 / `source_sites=2687` / `env_total=696` / `device_vars=322`。
- 2027-01-01 全项目文档整理：将 `KNOWN_ISSUES.md` §一.1 R297–R304 逐字迁至 `docs/archive/known-issues-p1-chain-detail-r297-r304.md`（KNOWN_ISSUES 85.5→59.5 KB），`results/analysis/README.md` 的 R297–R304 速查行迁至 `results/analysis/round-index-r297-r304.md`（62.9→52.9 KB），`docs/DOCUMENTATION_GUIDE.md` 历史整理记录迁至 `docs/archive/documentation-cleanup-log-2026-2027.md`（14.9→4.3 KB），README.md 24.8→22.8 KB、README.en.md 26.4→24.2 KB 合并重复近期段并统一 Round 308/475 探针/461 报告/360 artifact/`source_sites=2679` 口径；修正 KNOWN_ISSUES §四 `r3_*`–`r308_*` 与 qemu-fr/README Round 308 表述；全仓 `audit_docs.py`: 596 文件 / 2279 相对链接 / 0 断链 / 0 oversized / 0 重复标题；无代码、探针或环境变量改动。

## 3. 每一轮定时任务的文档整理清单

每轮（无论是否取得新 P1 证据）均须执行并汇报：

1. 运行 `python3 qemu-fr/tools/audit_docs.py`，确认 `0 broken links`、`0 oversized active docs`、`0 duplicate headings`。
2. 检查本轮新增的探针/报告是否只在索引追加一行、是否在 `docs/progress-log.md` 与 `results/analysis/README.md` 最近速查中登记，是否导致活跃文件越过 100 KB；若越过，立即按 §2 逐字迁出旧段。
3. 刷新过期计数与轮次上限（探针数、专题报告数、`env_total`/`undocumented_device`、`Round 2–N` 表述），以当次 `audit_assertions.py` / `audit_boundaries.py` 实测为准；已勘误口径（R180/R189/R192/R153 等）不得回潮。
4. 检查中英 README 与 `KNOWN_ISSUES.md` 口径一致；发现断链、重复标题或自相矛盾的旧数字即修。
5. 提交前执行 `python3 qemu-fr/tools/check_upload_rules.py`（默认 `pending` 模式）、提交后执行 `python3 qemu-fr/tools/check_upload_rules.py --mode head`，确认 0 处本地主机绝对路径且包含 `README.md`（`--mode` 仅接受 `pending`/`head`，缺参或非法值退出码为 2）。
- 2027-01-02 Round 332 文档整理：`docs/progress-log.md` 新增 R332 段并把 R320 逐字迁至 [`archive/progress-log-r320.md`](archive/progress-log-r320.md)（活跃日志 R321–R332 共 12 轮）；`KNOWN_ISSUES.md` §一.1/§一.3 新增 R332 实证段并把 R328 逐字迁至 [`archive/known-issues-p1-chain-detail-r328.md`](archive/known-issues-p1-chain-detail-r328.md)（活跃段 R329–R332，同步 499 探针/485 报告/384 artifact/`source_sites=2694`/`env_total=696`/`device_vars=322` 与基线表）；`results/analysis/README.md` 新增 R332 速查行并把 R328 行逐字迁至 [`round-index-r328.md`](../results/analysis/round-index-r328.md)（速查表 R329–R332 共 4 行，同步 485 篇/384 子目录）；`README.md`/`README.en.md`、`docs/README.md`、`qemu-fr/README.md`、`qemu-fr/docs/README.md`、`results/README.md` 同步 Round 332 基线、归档指针与 499/485/384 计数；全仓 `audit_docs.py` 0 断链且 `check_upload_rules.py` PASS；无代码、探针或环境变量改动。
- 2027-01-02 Round 331 文档整理：`docs/progress-log.md` 新增 R331 段并把 R319 逐字迁至 [`archive/progress-log-r319.md`](archive/progress-log-r319.md)（活跃日志 R320–R331 共 12 轮）；`KNOWN_ISSUES.md` §一.1 新增 R331 实证段并把 R327 逐字迁至 [`archive/known-issues-p1-chain-detail-r327.md`](archive/known-issues-p1-chain-detail-r327.md)（活跃段 R328–R331，同步 498 探针/484 报告/383 artifact/`source_sites=2693`/`env_total=696`/`device_vars=322` 与基线表）；`results/analysis/README.md` 新增 R331 速查行并把 R327 行逐字迁至 [`round-index-r327.md`](../results/analysis/round-index-r327.md)（速查表 R328–R331 共 4 行，同步 484 篇/383 子目录）；`README.md`/`README.en.md`、`docs/README.md`、`qemu-fr/README.md`、`qemu-fr/docs/README.md`、`results/README.md` 同步 Round 331 基线、归档指针与 498/484/383 计数；全仓 `audit_docs.py` 0 断链且 `check_upload_rules.py` PASS；无代码、探针或环境变量改动。
