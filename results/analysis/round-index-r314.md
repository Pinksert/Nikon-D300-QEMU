# 逐轮速查归档：R314

> 原文自 [`results/analysis/README.md`](../README.md) 最近速查表迁出（2027-01-02 Round 318 整理）。

| 报告 | 计数 | 结论摘要 |
| --- | --- | --- |
| R314 | 新增 1 个默认关规格契约开关（7 PASS）：§一.1 按 FR80 Ch.24 Table 24-7/24-12 实现 UART1 FIFO/非 FIFO 统一 `SSR.RDRF` 契约（`D300_A_UART_RDRF_FIFO_CONTRACT=1`）——P1 40 组契约表/4 组门控、P1b 队列轨迹、S1 静态锚点全中；D0 默认 `phase=c01/b_count=3/rx80=398` 三 PC 0；D1 仅开契约 `phase=spi/b_count=232/rx80=4413` 三 PC 各 1、STW 2（复跑观测 early 0 PC/rx80≈611–632 与 deep 各 1/rx80≈4030–4415 双模）；D2 compat 开 `phase=spi/b_count=233/rx80=4503` 三 PC 各 1；默认路径不变，P1 §一.1 仍 OPEN | [`r314_uart_fifo_rdrf_contract.md`](r314_uart_fifo_rdrf_contract.md) |
