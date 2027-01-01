# 逐轮速查归档：R313

> 原文自 [`results/analysis/README.md`](../README.md) 最近速查表迁出（2027-01-02 Round 317 整理）。

| 报告 | 计数 | 结论摘要 |
| --- | --- | --- |
| R313 | 新增 1 个默认关兼容开关（7 PASS）：§一.1 锁定 R312 动态边界唯一根因——R262 提交 `8e277904` 在 `d300_a_uart.c` RDR 读路径新增 RX FIFO 守卫；P1/P1b 16+20 组纯函数与反事实、S1 静态锚点全中；D0 默认 `phase=c01/b_count=3/rx80=384-398` 三 PC 0；D1 兼容开 `phase=spi/b_count=229-231/rx80=4313-4600` 三 PC 各 1、STW 2 条；D2 all0 帧三 PC 0；默认 R262 守卫不变，P1 §一.1 仍 OPEN | [`r313_r260_dynamic_uart_rdr_compat_root_cause.md`](r313_r260_dynamic_uart_rdr_compat_root_cause.md) |
