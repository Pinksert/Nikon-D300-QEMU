# Round 286 逐轮报告索引

| 报告 | 计数 | 结论摘要 |
| --- | --- | --- |
| R286 | 纯只读零 C/H、零新增 env、零 flag/RAM/IRQ/帧注入（9 PASS）：A ROM `ldi #7` 303 处经基本块收窄仅 3 处地址读（`0xA7556` 测 bit3、`0xA8AD6/0xA8B58` 测 bit1），同块无写 `[0x7]`；直接寻址 `dmov* #7` 12 处（4 写 8 读），`0x80116/0xF812C` 前接 `ldi:8 #0; mov r0,r13` 恒写 0，`0xE69A6/0xFCF0C` 非到达；澄清 `0x8E982` 经 `int/bra` 跳走、`0x8E99E` 实写 `[0x3FF90]`，`0xCCA92` 经 `mov r4,r13` 为间接索引；O1/O2/O3 各 256 字节 0 失配，P1 与反事实非恒真；真桥 `stw [0x7]` 仅 `0x80116` size=1 old=new=0 steps=2110 去重 1 条、三读点 reglog 0 命中、HMP 末态 `[0x7]=0x00`/bit1=0，`phase=spi`/`b_count=783`/`spi_xfers_n=405`/`settle.ok=true`，B `mode=2`/`t7_state=0x100004`/`done=0`/`D44B=40000040`；P1 OPEN | [`r286_0007_bit1_natural_value.md`](r286_0007_bit1_natural_value.md) |
