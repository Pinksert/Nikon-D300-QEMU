# 逐轮速查归档：R315

> 原文自 [`results/analysis/README.md`](../README.md) 最近速查表迁出（2027-01-02 Round 319 整理）。

| 报告 | 计数 | 结论摘要 |
| --- | --- | --- |
| R315 | 纯只读零 C/H、零新增 env、零 flag/RAM/IRQ/帧注入（7 PASS）：§一.1 UART1 外部帧供给率与 Task 1 门控不变量边界——P1 0.5/2/5 ms × 12 s 帧数 24000/6000/2400、总字节 336000/84000/33600、每帧 14B mod256=0 且全 bit3=1、速率 28000>7000>2800 B/s；P1b all8 包络分类器（early≤1200/deep≥3800/gap unknown）历史 12+14 全中与 1200/1201/3800 反事实；S1 R314 契约与 `0x8155A/0x8156C/0x81366/0x81C7C` 锚点全中；D1 0.5 ms all8 ×2 全 deep（`rx80=[4671,4519]` 三 PC 各 1、检查位 bit3=1）、D2 同配置 all0 ×2 全 early（`rx80=[939,1048]` 仅 `0x8155A=1`）、D3 5 ms all8 ×2 得 `[deep,early]`（`rx80=3974/501`）证伪固定周期阈值；CF 检查位/下游 PC 同步翻转并交叉 R314 deep `rx80=4413`；门控不变量 `0x8155A` bit3 ⇔ `0x8156C`/`0x81C7C`，双模归因宿主 wall-clock 发送竞态，P1 §一.1 仍 OPEN | [`r315_uart1_supply_rate_gate_boundary.md`](r315_uart1_supply_rate_gate_boundary.md) |
