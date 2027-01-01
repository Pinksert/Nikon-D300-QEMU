# Round 283 逐轮报告索引

> 2027-01-01 Round 295 单轮整理自 `results/analysis/README.md` 最近速查表逐字迁出（相对链接不变）。

| 报告 | 计数 | 结论摘要 |
| --- | --- | --- |
| R283 | 纯只读零 C/H、零新增 env、零 flag/RAM/IRQ/帧注入（11 PASS）：`0xA8A98` 全 ROM 0 立即数引用/0 直接分支，唯一调用点 `0xA8A06 call op5=0,*144→0xA8A98`（`0xA89EE` 内），`0xA89EE` 仅由 `0xA6CC0/0xA6D9C` 两处 `ldi #0xA89EE,r12`+`call r12` 调用；`0xA8A02 btstl #0x1,r8` 测 `[0x4561D]` bit0，bit0=0 经 `0xA8A04 beq *4→0xA8A0A` 跳过调用与 `0xA8A08 bandl #0xE`，bit0=1 调用返回后只清 bit0（保留 bits1..7）再于 `0xA8A0A` 测 bit3；上游 `[0x45627]` 18 引用/18 def-use/12 写站（10 站恒写 0、`0xA6D80/0xA6DA8` 栈槽保存恢复恒等、`0xA7F30..0xA7F3A` 从 `[0x4562C]` 拷贝、6 站只读）；O1–O4 各 256 组真实 ROM Oracle 0 失配，P1 256 组与反事实非恒真；真桥 D1 `0xA8A02/0xA8A06/0xA8A08=1/0/0`、`stw [0x4561D]` 8 行 bit0 全 0，D2 `0xA7C16/0xA7D64/0xA7D12=2/2/0`、`[0x45627]` 经 `0xA7F3A` 0x40→0x28→0x27 且 `0xA7D64` 读到 0x28/0x27，但 r4 低字节 0x34≠0 走 `0xA7D62` 旁路（修正 R281 归因），`stw [0x45627]` 7 行；P1 OPEN（[`r283_a8a98_caller_gate.md`](r283_a8a98_caller_gate.md)） |
