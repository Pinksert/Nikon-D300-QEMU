# 逐轮速查归档：R310

> 原文自 [`results/analysis/README.md`](../README.md) 最近速查表迁出（2027-01-02 Round 314 整理）。

| 报告 | 计数 | 结论摘要 |
| --- | --- | --- |
| R310 | 纯只读零 C/H、零新增 env、零 flag/RAM/IRQ/帧注入（8 PASS）：§一.1 A 侧 UART3 TX 响应缓冲 `0x4184E`→TDR `0xAD64E`→B CTR5C `0x61` RX 字节守恒与 `0x32` 缺席闭包——TDR 原语及 5 个直接 call 点、`buffer[0]=[0x41A5C]`/c、`buffer[1]=desc[0]`、`0xACF8C` 校验、`0xAD716` 载荷；描述符表 80 项 `desc[0]` 22 种无 `0x32`，`desc[1]==0x32` 仅 cmd0x45 且构建器不读，cmd0x20 特例取 `[0x3F5CD]`；纯模型 TX 源 80 组与响应头 80 项 0 失配、各 4 反事实；真桥 `phase=spi/settle.ok=True`、应答含 `0e03400000ae`、A TX 与 B RX **605 字节逐字节相等**、A TX 全 PC=`0xAD658`、TX/RX/handler1 三处 `0x32` 计数 0；STW A `[0x4184E..+32]` 370 条写者全在静态集合并与 HMP 重放一致；handler1 43 次与 DA83 写值全等、字节序列为 RX 有序子序列；B 入口无 `0x32` 源于 A 响应构建不产生 `0x32`，P1 §一.1 仍 OPEN | [`r310_a_tx_buffer_to_b_rx_0x32_absence_closure.md`](r310_a_tx_buffer_to_b_rx_0x32_absence_closure.md) |
