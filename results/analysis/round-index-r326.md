# 逐轮速查归档：R326

> 原文自 [`results/analysis/README.md`](../README.md) 最近速查表迁出（2027-01-02 Round 330 滑窗整理）。

| 报告 | 计数 | 结论摘要 |
| --- | --- | --- |
| R326 | 纯只读零 C/H、零新增 env、零 flag/RAM/IRQ/帧注入（g4b 为既有默认关诊断对照；10 PASS）：§一.1 `[0x3F050]` watch 宽度伪影纠正与 Task1 G6 上游链真实到达——`0xAE0F6 ldi #0xAE08A,r0`/`0xAE0FA ldi #0xAF4A6,r12`/`0xAE0FE call:d r12` 的延迟槽 `0xAE100 st r9,r0` 在跳入 `0xAF4A6` 前执行（`trans_callrd` RP=PC+4、延迟跳转 `pending_pc/valid`），槽写 `0x000AE08A` 而非 r13；`d300_watch.c` `valid.max=4/impl.max=1` 按字节拆分，守卫 `size>len||offset>len-size` 使 len1 的 32 位访问丢低 3 字节（`0xAE100` 只剩 `00`、`0x80C38` 读回 0→`0x81336`），构成 R321 双截断伪影；len4 完整 `00 0A E0 8A`→`0x000AE08A`，state3 `0xAE104`/清槽 `0xAE11E`/`0xAF612`/置 `[0x3F404].bit7` `0xAE152/0xAE156` 可达；`0x81960` 为 G6 返回点，两个 `call:d 0x8C712` 返回点 `0x8196A/0x81972`（`0x81970` 是第二处延迟槽，R154 D3 误选）；动态 D1 clean len4 45 s 正控 `0x81758=4`、`0xAE08A=0/0xAE104=0`、槽仅开机全 0；D2 g4b len1 45 s 复现 `0xAE08A=22/0xAE104=0` 且 watch 仅 `0x3F050` 单字节全 0；D3 g4b len4 55 s `0xAE08A=5090/0xAE104=2545/0xAF6B6=1`，7635 字事件（`0xAE08A` 2545/清 0 5090）、首条完整 4 字节 `0x000AE08A`；D4/D5 `0xAF6B6=1/0x81960=1/0x8196A=1`（r4=1,r5=0x4000）、`0x81972=0`；结论纠正 R321/R154 采样结论，但 clean 自然路径仍 0，P1 §一.1 仍 OPEN | [`r326_watch_width_3f050_correction.md`](r326_watch_width_3f050_correction.md) |
