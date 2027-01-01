# Round 281 逐轮报告索引

> 2027-01-01 Round 293 单轮整理自 `results/analysis/README.md` 最近速查表逐字迁出（相对链接不变）。

| 报告 | 计数 | 结论摘要 |
| --- | --- | --- |
| R281 | 纯只读零 C/H、零新增 env、零 flag/RAM/IRQ/帧注入（11 PASS）：`[0x4561D]` 直接引用 24 站、写指令 42 站；仅 `0xA8386/0xA83F8` 两处 `borl #1` 置 bit0，`0xA6ED4/0xA838A/0xA83FC/0xA8A08` 四处清 bit0，余 36 站保持 bit0；两处置位块以 `[0x3F81D]` bit0=0 为前置，按 `[0x3F7D3]` bit2（`btstl #4` one-hot）选置/清并同步 `[0x3F829]` bit0；`0xA82E2` 唯一调用点 `0xA7D14` 由 `[0x45627]`∈`{0x22,0x25,0x27,0x28}` 为门；`[0x3F7D3]` 直接引用 21 处均无直接写指令，初始化 56 项表第 9 项经 `0xA6E6E` 清零；O1/O2 各 48 组真实 ROM Oracle 0 失配，P1 42×256 与 M1 非恒真；两桥 D1 `0xA82E2/0xA7D12/0xA7C16=0/0/2`、`stw [0x4561D]` 8 行 bit0 全 0，D2 `0xA8386/0xA83F8/0xA8A08=0/0/0`、`stw [0x3F7D3]` 仅两行 old=new=0，`phase=spi`/B `mode=2`/唤醒 1 次；P1 OPEN | [`r281_4561d_bit0_writer_chain.md`](r281_4561d_bit0_writer_chain.md) |
