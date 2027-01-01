# 逐轮速查归档：R312

> 原文自 [`results/analysis/README.md`](../README.md) 最近速查表迁出（2027-01-02 Round 316 整理）。

| 报告 | 计数 | 结论摘要 |
| --- | --- | --- |
| R312 | 纯只读零 C/H、零新增 env、零 flag/RAM/IRQ/槽值注入（9 PASS）：§一.1 合法 UART1 加和帧→Task 1 `[0x3F0EB]` bit2 门→cmd0x32 位图生产分支静态/纯模型/ROM Oracle 闭包与当前外部帧动态边界——S1–S3 锚点 26/19/40 全中（`0x8E646/0x8E692/0x8E6AA/0x8E83C`、`0x99776..0x99782`、`0x8155A..0x8156C`、`0x81366..0x81C7C`、`0x81874..0x818C0`、`0xA142C..0xA14D4`）；P1/P2 纯模型 64 组穷举 0 失配且 5 反事实非恒真；O1 真实 A ROM Oracle `0x8155A` 4 组输出 `0x00/0x68` 与 `0x04/0x6C`；D1 默认真桥 `phase=spi/b_count=769`、`0x81366=1/0x81C36=0/0xA14CC=0`、`[0x3F8CC]` bit2 未置位；D2 R260 preload-pause 外部 all8 帧当前 `phase=c01/b_count=3/rx80=342`、三 PC 全 0、位图 bit2 未置位（历史 `phase=spi/b_count=234/233` 三 PC 各 1，当前不可复现，动态边界）；P1 §一.1 仍 OPEN | [`r312_a_valid_uart1_frame_task1_producer_branch_closure.md`](r312_a_valid_uart1_frame_task1_producer_branch_closure.md) |
