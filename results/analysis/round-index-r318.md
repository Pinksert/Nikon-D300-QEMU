# 逐轮速查归档：R318

> 原文自 [`results/analysis/README.md`](../README.md) 最近速查表迁出（2027-01-02 Round 322 滑窗整理）。

| 报告 | 计数 | 结论摘要 |
| --- | --- | --- |
| R318 | 纯只读零 C/H、零新增 env、零 flag/RAM/IRQ/帧注入（8 PASS）：§一.1 同步事件 0x7D 确认后 `[0x3F409].bit2` 快速清除链——`0x8884A` 是同步事件码 0x7D 投递/确认助手（清 flag8 bit13/14→以 `r4=arg5=0x7D` 调 `0x89724`→按 arg4=1/2 写侧带标记→`sys_wai_flg(flag8,0x6000,mode=2)`→再清 flag8 bit13/14→`0x888E4 bandl #0xB` 清 bit2→`call 0x888F0`）；全镜像直接 call `0x8884A` 恰 3 处，唯 `0x88A10` 传 `r4=1`（`0x88814/0x88842` 传 `r4=2`）；S3 `[0x3F409]` 含 `borl #0x4`（0x89744/0x89756）与 `bandl #0xB`（含 0x888E4）、无 `stb`；S4 纯函数非恒真；D0 `r318_uart0_only` `phase=spi/b_count=225/uart_raise=0/三 PC 0/0/0`；D1 `r318_irq_ss0` 叠 `D300_A_UART0_IRQ=1`+外部 `"SS"` `phase=spi/b_count=52/uart_raise=1/三 PC 1/1/1`，`[0x3F409]` 0→0x04@0x89756→`0x88A10`(r4=1)→`0x8884A`(r4=1,r5=0x7D)→`0x888BE`→0→@0x888E4（置位到清除 288 步），同窗口 `[0x3F5CC]` 0x49→0x7D、`[0x3FE6A]` 0x10→0、`[0x3F409]` 04→04；CF 动态入口得 0x00、r4=2 得 None、掩码 #0x7 得 0x04，P1 §一.1 仍 OPEN | [`r318_event7d_ack_bit2_clear_chain.md`](r318_event7d_ack_bit2_clear_chain.md) |
