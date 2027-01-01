# Round 284 逐轮报告索引

| 报告 | 计数 | 结论摘要 |
| --- | --- | --- |
| R284 | 纯只读零 C/H、零新增 env、零 flag/RAM/IRQ/帧注入（11 PASS）：A ROM `0xA7C16` 仅 3 处立即数引用（`0xA6C08/0xA6C68/0xA6D72` 的 `ldi #0xA7C16,r12`+随后 `call r12`），无直接分支/0 32/24 位指针表项；三点前均紧邻 `ldi #0xA7BBC,r12`+`call r12`，`0xA7BBC` 内仅一处写 r4（`ldi #0x41834,r4`）并以 `0xA7C12 ret:d` 返回，故 `0xA7C16` 入口 r4 恒 `0x41834`（低字节 `0x34`）；门片 `0xA7C2E..0xA7C3E` 仅低字节 0 进 `0xA7C40`，自然走 `0xA7C3A jmp→0xA7D62` 旁路，`[0xA7C40,0xA7D62)` 唯一外部入口是 `0xA7C38 beq`；`0xA7D14 call→0xA82E2` 及 `0xA8386/0xA83F8` bit0 setter 在固件直接调用图静态不可达；O1 384/O2 256/O3 192 组真实 ROM Oracle 0 失配，P1 256 组与反事实非恒真；真桥 D1 `0xA7BBC/0xA7C16/0xA7D14=3/2/0`、r4 恒 0x41834，D2 `0xA7C16/0xA7D62/0xA7C40=2/2/0`；P1 OPEN | [`r284_a7c16_r4_caller_bypass.md`](r284_a7c16_r4_caller_bypass.md) |
