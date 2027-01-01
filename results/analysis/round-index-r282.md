# Round 282 逐轮报告索引

> 2027-01-01 Round 294 单轮整理自 `results/analysis/README.md` 最近速查表逐字迁出（相对链接不变）。

| 报告 | 计数 | 结论摘要 |
| --- | --- | --- |
| R282 | 纯只读零 C/H、零新增 env、零 flag/RAM/IRQ/帧注入（12 PASS）：`[0x3F81C]` 60 引用/27 写站（set 2 `0xA8AC8/0xA8B52 borl #2`、clear 3 `0xA8ADC/0xA8B8C/0xA8F18 bandl #0xD`、store 1 `0xA6E5E`、preserve 21）；`0xA8AA8` 测 bit1，bit1=0 时 `0xA8AB0` 测 `[0x3F411]` bit3，bit3=0 调 `0xA8F10` 清 bit1，bit3=1 按 `[0x41832]` u16==2 跳 `0xA8B2A` 否则置 bit1，再经 `[0x7]` bit1/`0xA7F10` 返回条件清位；`[0x3F411]` 57 引用/45 def-use 写站（直接 set 3 `0x826B4/0x83576/0x8380E`、clear 2 `0x82EF0/0x83812`、假路径 store `0x836D8`、preserve 39）；O1 16/O2 256/O3 256/O4 512 组真实 ROM Oracle 0 失配；真桥 D1 `0xA8A98/0xA8AC8/0xA8B52=0/0/0`、`stw [0x3F81C]` 10 行 bit1 全 0，D2 `0x83576/0x8380E/0x83812=0/98/0`、`0x8380E` 首次把 bit3 0→1（0x13→0x1B）后保持 1、无清位行、`stw [0x3F411]` 377 行并补入运行期写者 `0x8270C`；P1 OPEN | [`r282_3f81c_bit1_writer_chain.md`](r282_3f81c_bit1_writer_chain.md) |
