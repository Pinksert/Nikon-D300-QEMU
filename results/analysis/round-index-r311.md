# 逐轮速查归档：R311

> 原文自 [`results/analysis/README.md`](../README.md) 最近速查表迁出（2027-01-02 Round 315 整理）。

| 报告 | 计数 | 结论摘要 |
| --- | --- | --- |
| R311 | 纯只读零 C/H、零新增 env、零 flag/RAM/IRQ/帧注入（10 PASS）：§一.1 A 侧 Task 1 门 `0x81366 btstl #4,[0x3F0EB]`→`0x81A2C(r8=1)`→`0x81388→0x81B2A→0x81BF4` 与 cmd0x32 位图位 `[0x3F8CC]` bit2 生产分支闭包——S1–S3 锚点（27/32/55 全中）：`0x81366` bit2 清零走 `0x818C4/0x8199A/0x819EA→0x813D6`，置位走 `0x81A2C`；`0x81BF4` 的 EA bit1/3 旁路 `0x81C58`，否则 `0x81C36` 测 bit2：已置位回 `0x81C18`，清零顺序 `0x81C52 call:d 0x81874`（延迟槽 r4=1）→`0x81874` 调 `0x81858(1,0x19,0x82320)`/按 arg 置清 EA bit6→`0x818A2 ldi #0xA142C,r12; 0x818A6 call:d` 延迟槽 `0x818A8 ldi #1,r4` 恒传 r4=1→`0xA1430 btstl #4,[0x3F8CC]`、`0xA1496 bne→`0xA14C8`、`0xA14CC borl #4,[0x3F8CC]` 与 `0xA14D2 borl #4,[0x3F252]`；P1–P3 纯模型 512/65536/8 组 0 失配+反事实；O1 真实 A ROM 8 组（EA×gate）与 O2 8 次（`0x81874` arg 0/1×gate 0/4 + 停 `0xA142C` 核 r4=1）全 0 失配；真桥 D1 `0x81366/0x813D6/0x81A2C=1/1/0`、`[0x3F0EB]` bit2=0，D2 `0x81C36/0x81C52/0x82650=0/0/0`、`[0x3F8CC]` bit2=0 且仅 1 条启动零写；结论：生产分支本身可无条件置位，但默认窗口停在上游 Task 1 `[0x3F0EB]` bit2 门，P1 §一.1 仍 OPEN | [`r311_a_task1_81bf4_cmd32_bitmap_producer_branch_closure.md`](r311_a_task1_81bf4_cmd32_bitmap_producer_branch_closure.md) |
