# 逐轮速查归档：R316

> 原文自 [`results/analysis/README.md`](../README.md) 最近速查表迁出（2027-01-02 Round 320 十轮全项目整理）。

| 报告 | 计数 | 结论摘要 |
| --- | --- | --- |
| R316 | 纯只读零 C/H、零新增 env、零 flag/RAM/IRQ/帧注入（10 PASS）：§一.1 UART0 事件码倒计时握手门动态边界——静态闭合投递助手 `0x89724` 写 `[0x3F5CC]`/双路径置 `[0x3F409].bit2`、派发器 `0x80746 btstl #0x4`、倒计时 `0x89DCA` 检查 `[0x3FE6A].bit3` 且计数==`0x47` 才调装配 `0x899A0`（写 `[0x3F048]=0x89B60`）、快速清 bit2 `0x888E4 bandl #0xb`、`0x4B` 双路径与纯函数边界全中；真实双机桥 D0 仅 UART0 无 IRQ 不 raise、D1 叠加 `D300_A_UART0_IRQ=1` + 3.0 s 外部 `"SS"` 实际触发 `0x89724` 投递 `0x49→0x7D` 并置 `[0x3F409].bit2=0x04`，约 140 条指令后被 `0x888E4` 清 0 早于派发器采样，`[0x3FE6A].bit3` 恒 0 截断 `0x89DCA/0x899A0`，`[0x3F04A]` 仅 `0x8A` 无 `0x9B`；0x4B 路径未触发，CF flag3=0/计数≠`0x47` 不触发，P1 §一.1 仍 OPEN | [`r316_uart0_event_countdown_handshake_gate.md`](r316_uart0_event_countdown_handshake_gate.md) |
