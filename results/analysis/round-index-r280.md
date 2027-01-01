# Round 280 逐轮报告索引

> 2027-01-01 Round 292 单轮整理自 `results/analysis/README.md` 最近速查表逐字迁出（相对链接不变）。

| 报告 | 计数 | 结论摘要 |
| --- | --- | --- |
| R280 | 纯只读零 C/H、零新增 env、零 flag/RAM/IRQ/帧注入（12 PASS）：`[0x3F81D]` 直接引用 20 站、写者 16 站；`0xA6AB8/0xA769E/0xA834E` 置 bit1/2/3，4 个 `bandl` 与 7 个 `borh/bandh` 保留 bit0；仅 `0xA8B60/0xA987A` 置 bit0，无清位点（粘滞）；`0xA8A98` 需 `[0x4561D]` bit0=1、`[0x3F81C]` bit1=0、`[0x3F411]` bit3=1、`[0x7]` bit1=1；`[0x3F0A4]=0xA986E` 由 `0xA8B40` 安装；向量 `0xFFF3C`→`0x80F8A` 经 `[0x3F0A4]` 间接 call，`0xA986E` 需 `[0x3F81C]` bit1=1；O1 256/O2 1024/O3 768 组 Oracle 0 失配，M1 32 组；两桥 D1 `0xA89EE/0xA8A02/0xA8A98=1/1/0`、D2 `0x80F8A/0x80FD6/0xA986E=0/0/0`，`phase=spi`/B `mode=2`/唤醒 1 次，`stw [0x3F81C..0x3F81D]` 各 12 行无置位行，自然 bit0=0；P1 OPEN | [`r280_3f81d_bit0_writer_chain.md`](r280_3f81d_bit0_writer_chain.md) |
