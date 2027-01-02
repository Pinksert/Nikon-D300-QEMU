# 逐轮速查归档：R317

> 原文自 [`results/analysis/README.md`](../README.md) 最近速查表迁出（2027-01-02 Round 321 滑窗整理）。

| 报告 | 计数 | 结论摘要 |
| --- | --- | --- |
| R317 | 纯只读零 C/H、零新增 env、零 flag/RAM/IRQ/帧注入（8 PASS）：§一.1 `[0x3FE6A].bit3` 自然上游硬门——S1 `0x89D62` 内 `0x89D84 ldi #0xe`/`0x89D88 btstl #0x2` 判 `[0x0E].bit1`，仅 bit1=1 才 `bne:d → 0x89DA4`（延迟槽装 `[0x3FE68]`）且计数>=0xA 才 `0x89DB8 borl #0x8` 置 bit3/投递 0x4B；S2 全镜像 `[0x0E]` 位操作仅置/清 bit3、置/清 bit5、测 bit4、唯一 `0x89D88` 测 bit1，无置 bit1 写者/无 `stb`，开机 0x24 bit1=0；S3 `[0x60]`=UART0 SSR（ORE 0x08/FRE 0x10/PE 0x20/REC 0x80），`0x88AD6 btsth #0x1` 正测 SSR.FRE 才 `0x88AE6` 置 F405.bit7；S4 纯函数全门/计数 9/10 非恒真；D0/D1（12 s，D1 叠 `D300_A_UART0_IRQ=1`+外部 `"SS"`）PC `0x80670=3551/3550`、`0x89D62=0/0`、`0x89DB8=0/0`、`uart_raise=0/2`，两组 `[0x0E]` 各 97 条写 bit1 恒 0、F405/3FE68 仅开机零初始化、3FE6A 无 bit3、3F5D3 0x08@`0x89E66`；CF 强制全门 True 非恒真，P1 §一.1 仍 OPEN | [`r317_uart0_ssr_fre_bit3_upstream_gate.md`](r317_uart0_ssr_fre_bit3_upstream_gate.md) |
