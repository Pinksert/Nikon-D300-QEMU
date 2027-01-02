# 逐轮速查归档：R319

> 原文自 [`results/analysis/README.md`](../README.md) 最近速查表迁出（2027-01-02 Round 323 滑窗整理）。

| 报告 | 计数 | 结论摘要 |
| --- | --- | --- |
| R319 | 纯只读零 C/H、零新增 env、零 flag/RAM/IRQ/帧注入（9 PASS）：§一.1 `0x8884A` 同步事件 0x7D 确认助手侧带标记写入端——序言 `r8=0x3F9A3/r10=0x3F4C8/r11=0x3F5CD`；arg4=1 分支 `0x88882` 读 `[0x3F5D5]`、`0x8888A orb` 写 `[0x3F9A3]`、`0x8889C` 写 `[0x3F5CD]=3`、`0x888A2 borh #4` 置 `[0x3F8C7].bit6`；arg4=2 分支写 `[0x3F5CD]=2`、`0x888BC borh #1` 置 `[0x3F8CE].bit4`；其它跳过；全镜像引用 21/9/3 处且助手外有读者；纯函数非恒真且写集互斥；D0 `uart0_only` `phase=spi/b_count=291/uart_raise=0/三 PC 0`、侧带非零写全无；D1 `irq_ss` 叠 `D300_A_UART0_IRQ=1`+外部 `"SS"` `phase=spi/b_count=52/uart_raise=1/三 PC 1/1/1`，`0x8884A` 入口（r4=1,r5=0x7D）与 `0x888BE` 间按序 `0x8888A [0x3F9A3] 0→0`、`0x8889C [0x3F5CD] 0→3`、`0x888A2 [0x3F8C7] 0→0x40`，窗口内 `3F5D8/3F4C8/3F8CE` 无写，随后 `0x888E4` 清 `[0x3F409]` 04→00；CF 动态入口 r4=1 得 `(3,0x40,0)`、改 r4=2 得 `(2,0,0x10)`、r4=0 得无侧带；仅闭合写入端，P1 §一.1 仍 OPEN | [`r319_event7d_sideband_markers.md`](r319_event7d_sideband_markers.md) |
