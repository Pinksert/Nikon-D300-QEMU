# 逐轮速查归档：R324

> 原文自 [`results/analysis/README.md`](../README.md) 最近速查表迁出（2027-01-02 Round 328 滑窗整理）。

| 报告 | 计数 | 结论摘要 |
| --- | --- | --- |
| R324 | 纯只读零 C/H、零新增 env、零 flag/RAM/IRQ/帧注入（10 PASS）：§一.2 B 侧 Task22 分派选择器 `u32[0x9F59F8B8]` 写者与 `_WT4????.BIN` 上游闭包——`0x17AC50` 读选择器后 `sel-1<4` 查表 `0x1CAD94`（1→0x17ACAA、2→0x17AD06、3→0x17AD58、4→0x17ADA0，0/≥5→0x17ADEC）；直接 `ldi:32` 9 处（3 读 + 6 写），值 4 唯一写者 `0x17BA4C`；`0x17A60E` 以 `B300????.BIN`/`A300????.BIN`/`S???????.BIN`、`0x17A6B6` 以 `_WT4????.BIN` 经 `0x17BA58` 通配匹配经包装 `0x17B52E/0x17B59E/0x17B60C/0x17B67A` 置 1–4，`0x17B67A` 前置 `D00+0x36B==2`/`D00+0x3EE==0`/`>=0x1000000`；仅 sel=4 的 `0x17ADA0` 分支到 `0x17ADCC→0x19B8F0`；自然 B 6 s×4 路正控 `0x198038/0x170A52=1`，文件入口/包装/分派/值 4 写者 PC 全 0，`u32[0x9F59F8B8]` 仅开机 `0x40384` 写 0、无 1–4，`D00+0x36B/0x3EE` 仅同值写 0；`u16[0x9F5B4A98]==0x90F0` 来源未闭，P1 §一.2 仍 OPEN | [`r324_task22_selector4_writer_upstream_closure.md`](r324_task22_selector4_writer_upstream_closure.md) |
