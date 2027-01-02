# 逐轮速查归档：R327

> 原文自 [`results/analysis/README.md`](../README.md) 最近速查表迁出（2027-01-02 Round 331 滑窗整理）。

| 报告 | 计数 | 结论摘要 |
| --- | --- | --- |
| R327 | 纯只读零 C/H、零新增 env、零 flag/RAM/IRQ/帧注入（g4b 为既有默认关诊断对照；8 PASS）：§一.1 FRT_BE vec 0x3E 双回调槽 `[0x3F0E0]`/`[0x3F0E4]` 区分与 R208 槽位误读纠正——`0x8129C` 第一段 `0x812A6 ldi #0x3F0E0,r4`→B1 bit6/bit4 双门→`0x812C4 ld r4,r0`→`0x812CC call r0`；第二段 `0x812AA ldi #0x3F0E4,r8`→`0x812E8 ld r8,r0`→`0x812F0 call r0`；全 ROM `ldi:20`：`0xAE08A` 6 处、`0x3F0E0` 4 处、`0x3F0E4` 15 处、`0xA92E8` 仅开机 `0xA7F7A`；`0xAF462` 写槽/`0xAF49C` 清槽；纯函数 `frtbe_dispatch` 六输入五输出；D1 clean 45 s `phase=spi/b_count=349`、`0x8129C=0`、`[0x3F0E0]` 23 条字事件（`0xAE08A` 22 条/0 值 1 条）——槽已装但 ISR 未入；D2 g4b `b_count=526`、三 PC 均 2588、5177 字事件；D3 g4b watch `0x3F0E4` `0x8129C=2762/0x812F0=0`、仅 2 条字事件（开机 `0x0A92E8`），证伪 R208“g4b 改写 `[0x3F0E4]=0xAE08A`”；自然缺口收敛到 vec 0x3E IRQ 事件，P1 §一.1 仍 OPEN | [`r327_frtbe_two_slot_dispatch_correction.md`](r327_frtbe_two_slot_dispatch_correction.md) |
