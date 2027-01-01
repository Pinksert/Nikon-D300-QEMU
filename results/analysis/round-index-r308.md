# 逐轮速查归档：R308

> 原文自 [`results/analysis/README.md`](../README.md) 最近速查表迁出（2027-01-02 Round 312 整理）。

| 报告 | 计数 | 结论摘要 |
| --- | --- | --- |
| R308 | 纯只读零 C/H、零新增 env、零 flag/RAM/IRQ/帧注入（12 PASS）：§一.1 B 侧 Task 2 `D08F` 消费门（`0x120170`）与 slot 0x31 启动闭环——`ldi #0x9F58D08F` 19 条/raw BE 19/LE 0，Task 2 唯一 D08F 引用 `0x120170→0x120176 ldub→0x120178 cmp #0→0x12017A bne ->0x120184`，为零则 `0x12017C/0x120182 jmp 0x120302` 绕过整个 `0x120184..0x120300` 块；两处 `0x12E6F8` 入队（`0x1202E0` 路径 A/`0x120350` 路径 B）共同上游为 `D08F!=0` 或 `D09B.bit7=1`；`D08F!=0&&D09B.bit7=0→enqueue_A`（`0x1202C6` 置 bit7、等 flag3 `0x400000`），`D08F=0&&D098.bit7=0&&D09B.bit7=1→enqueue_B`（`0x120322/0x120336` 清 bit7、等 `0x400000`），其余 `0x1203AC..0x1203BE wai_flg(3,0x200000)`；纯模型 8 组表+262144 组计数 98304/16384/147456、零态恒 `wait_21`、启动轨迹无外部 cmd32→0 次/有 cmd32 rise→1 或 2 次；O1 10/O2 12/O3 9/O4–O6 各 4 组 Oracle 0 失配；真桥 `phase=spi/b_count=985/xfers=603/settle.ok=true`，B reglog `0x120170/0x120302/0x1203BE=1/1/1`、A `0x82632/0x81EB4/0x81874=0/0/0`，B `[D08F]/[D09B]/[D098]/[D08E]=00/00`、D09B `stw` 仅启动 `0x40384 old=new=0`；自然零态 Task 2 自身不能启动 slot 0x31，需外部 cmd32 先置 D08F，P1 §一.1 仍 OPEN | [`r308_b_task2_d08f_gate_slot31_start_closure.md`](r308_b_task2_d08f_gate_slot31_start_closure.md) |
