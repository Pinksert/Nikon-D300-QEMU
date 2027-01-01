# Round 287 逐轮报告索引

| 报告 | 计数 | 结论摘要 |
| --- | --- | --- |
| R287 | 纯只读零 C/H、零新增 env、零 flag/RAM/IRQ/帧注入（8 PASS）：A ROM `#0x3F413` 直接引用 69 站、无 raw 32-bit 指针；常量寄存器 def-use（跨分支/调用、至 ret/leave 止）候选写者 61 站——3 full store `0x826B2/0x83574/0x839BC`（前导 `ldi:8 #0,r0` 恒写 0）、16 bit setter（bits2..7 并集 `0xFC`）、42 band clear，不置/不清 bits0/1；O1 61×256=15,616 组真实 ROM 单指令 0 失配；O2 读门 `0x835CC..0x835D4` 全 256 字节仅 `0x00`→`0x835EE`、其余 255 值→`0x835D6`；启动清零 `0x80506..0x80520` 以 `0x80518` 写 `[0x3F000,0x4592C]` 6732 字，覆盖 `[0x3F413]` 的字 `0x3F410` 索引 260 值 0，Oracle 后 `[0x3F413]=0x00`、区外哨兵 `0x3EFFC=0x11` 保持；P1 启动清零+任意 store 得 0、反事实 `0x10/0x20/0x80` 翻 `0x835D6` 非恒真；真桥 `stw [0x3F413]` 713 行全 old=new=0（8 唯一 PC：`0x8495C/0x8495E/0x84984/0x84986/0x84C5C` 各142、`0x80518/0x82EDA/0x82F06` 各1，代表 setter reglog 0/0/0）、HMP byte3=0，`phase=spi`/`b_count=987`/`spi_xfers_n=603`/`settle.ok=true`，B `mode=2`/`t7_state=0x100004`/`done=0`/`D44B=40000040`；P1 OPEN | [`r287_3f413_writer_chain.md`](r287_3f413_writer_chain.md) |
